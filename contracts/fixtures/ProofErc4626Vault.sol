// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice The ERC-20 surface the vault uses on its underlying asset.
interface IProofVaultAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @notice The optional ERC-20 metadata getter the vault mirrors.
interface IProofVaultAssetMetadata {
    function decimals() external view returns (uint8);
}

/// @title ProofErc4626Vault
/// @notice First-party EIP-4626 vault that hpm's offline fork proofs deploy on local anvil
///         (design §9.2, §11.7; DD-42). A proof fixture, not a product: no fees, no caps, no
///         owner, no upgrade path.
/// @dev The vault's shares are its own ERC-20. `totalAssets` is the asset balance the vault
///      holds, so a plain transfer to it (a donation) raises the share price, which is the
///      attack the `mint`-based increase of `erc4626.vault_position` caps with an exact
///      allowance. Conversions use one virtual share and one virtual asset (OpenZeppelin's
///      decimals offset 0): the first deposit mints shares 1:1 and an empty vault never divides
///      by zero. Every conversion rounds in the vault's favour (EIP-4626): `deposit` and `redeem`
///      round down what they give, `mint` and `withdraw` round up what they take. Products are
///      checked, so amounts whose product exceeds 2^256 revert instead of wrapping.
contract ProofErc4626Vault {
    /// @notice ERC-20 name of the share token.
    string public constant name = "hpm Proof ERC-4626 Vault";
    /// @notice ERC-20 symbol of the share token.
    string public constant symbol = "hpmPV";

    /// @notice The underlying ERC-20 asset (EIP-4626 `asset()`).
    address public immutable asset;
    /// @notice The asset's decimals, or 18 when it does not report them.
    uint8 public immutable decimals;

    /// @notice Shares in circulation.
    uint256 public totalSupply;
    /// @notice Shares held by each account.
    mapping(address account => uint256 shares) public balanceOf;
    /// @notice Shares each spender may move for an owner.
    mapping(address owner => mapping(address spender => uint256 shares)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Deposit(address indexed sender, address indexed owner, uint256 assets, uint256 shares);
    event Withdraw(
        address indexed sender,
        address indexed receiver,
        address indexed owner,
        uint256 assets,
        uint256 shares
    );

    /// @notice The asset address holds no code.
    error AssetWithoutCode(address asset);
    /// @notice A zero address where an account is required.
    error ZeroAddress();
    /// @notice A deposit or mint that would mint no shares, or a redeem or withdraw that would
    ///         move no assets.
    error ZeroAmount();
    /// @notice An account holds fewer shares than it moves.
    error InsufficientShares(address account, uint256 held, uint256 needed);
    /// @notice A spender is allowed fewer shares than it moves.
    error InsufficientAllowance(address owner, address spender, uint256 allowed, uint256 needed);
    /// @notice The asset refused a transfer (it reverted or returned `false`).
    error AssetTransferFailed(address asset);

    constructor(address underlying) {
        if (underlying.code.length == 0) {
            revert AssetWithoutCode(underlying);
        }
        asset = underlying;
        decimals = _assetDecimals(underlying);
    }

    // -------------------------------------------------------------------------
    // EIP-4626 accounting
    // -------------------------------------------------------------------------

    /// @notice Assets the vault holds, donations included.
    function totalAssets() public view returns (uint256 assets) {
        address underlying = asset;
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x00, 0x70a08231)
            mstore(0x20, address())
            let ok := staticcall(gas(), underlying, 0x1c, 0x24, 0x00, 0x20)
            if iszero(ok) {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), 0x20) {
                revert(0, 0)
            }
            assets := mload(0x00)
        }
    }

    /// @notice Shares `assets` are worth, rounded down.
    function convertToShares(uint256 assets) external view returns (uint256) {
        return _toShares(assets, false);
    }

    /// @notice Assets `shares` are worth, rounded down.
    function convertToAssets(uint256 shares) external view returns (uint256) {
        return _toAssets(shares, false);
    }

    /// @notice The vault takes any deposit.
    function maxDeposit(address) external pure returns (uint256) {
        return type(uint256).max;
    }

    /// @notice The vault mints any amount.
    function maxMint(address) external pure returns (uint256) {
        return type(uint256).max;
    }

    /// @notice The assets `owner` can withdraw: its shares' worth, rounded down.
    function maxWithdraw(address owner) external view returns (uint256) {
        return _toAssets(balanceOf[owner], false);
    }

    /// @notice The shares `owner` can redeem: all of them.
    function maxRedeem(address owner) external view returns (uint256) {
        return balanceOf[owner];
    }

    /// @notice Shares a deposit of `assets` mints now (rounded down).
    function previewDeposit(uint256 assets) public view returns (uint256) {
        return _toShares(assets, false);
    }

    /// @notice Assets a mint of `shares` takes now (rounded up).
    function previewMint(uint256 shares) public view returns (uint256) {
        return _toAssets(shares, true);
    }

    /// @notice Shares a withdrawal of `assets` burns now (rounded up).
    function previewWithdraw(uint256 assets) public view returns (uint256) {
        return _toShares(assets, true);
    }

    /// @notice Assets a redemption of `shares` pays now (rounded down).
    function previewRedeem(uint256 shares) public view returns (uint256) {
        return _toAssets(shares, false);
    }

    // -------------------------------------------------------------------------
    // EIP-4626 entry points
    // -------------------------------------------------------------------------

    /// @notice Takes `assets` from the caller and mints their worth in shares to `receiver`.
    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        shares = previewDeposit(assets);
        _enter(receiver, assets, shares);
    }

    /// @notice Mints exactly `shares` to `receiver` and takes their cost from the caller.
    function mint(uint256 shares, address receiver) external returns (uint256 assets) {
        assets = previewMint(shares);
        _enter(receiver, assets, shares);
    }

    /// @notice Pays exactly `assets` to `receiver` and burns their cost from `owner`'s shares.
    function withdraw(uint256 assets, address receiver, address owner)
        external
        returns (uint256 shares)
    {
        shares = previewWithdraw(assets);
        _exit(receiver, owner, assets, shares);
    }

    /// @notice Burns exactly `shares` of `owner` and pays their worth to `receiver`.
    function redeem(uint256 shares, address receiver, address owner)
        external
        returns (uint256 assets)
    {
        assets = previewRedeem(shares);
        _exit(receiver, owner, assets, shares);
    }

    // -------------------------------------------------------------------------
    // ERC-20 share token
    // -------------------------------------------------------------------------

    /// @notice Moves `value` shares from the caller to `to`.
    function transfer(address to, uint256 value) external returns (bool) {
        _transfer(msg.sender, to, value);
        return true;
    }

    /// @notice Moves `value` shares from `from` to `to` against the caller's allowance.
    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        _spendAllowance(from, msg.sender, value);
        _transfer(from, to, value);
        return true;
    }

    /// @notice Lets `spender` move up to `value` of the caller's shares.
    function approve(address spender, uint256 value) external returns (bool) {
        if (spender == address(0)) {
            revert ZeroAddress();
        }
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    // -------------------------------------------------------------------------
    // Internals
    // -------------------------------------------------------------------------

    /// @dev Mints `shares` to `receiver` for `assets` pulled from the caller. Effects come
    ///      before the asset transfer, and a failed transfer reverts the mint with it.
    function _enter(address receiver, uint256 assets, uint256 shares) private {
        if (receiver == address(0)) {
            revert ZeroAddress();
        }
        // A zero check, not a balance comparison: both sides are derived from `totalAssets`.
        // slither-disable-next-line incorrect-equality
        if (assets == 0 || shares == 0) {
            revert ZeroAmount();
        }
        totalSupply += shares;
        unchecked {
            // `balanceOf[receiver] <= old totalSupply`, so `balanceOf[receiver] + shares <= totalSupply`.
            balanceOf[receiver] += shares;
        }
        emit Transfer(address(0), receiver, shares);
        emit Deposit(msg.sender, receiver, assets, shares);
        _pullAsset(msg.sender, assets);
    }

    /// @dev Burns `shares` of `owner` (against the caller's allowance unless the caller is the
    ///      owner) and pays `assets` to `receiver`, effects first.
    function _exit(address receiver, address owner, uint256 assets, uint256 shares) private {
        if (receiver == address(0)) {
            revert ZeroAddress();
        }
        // A zero check, not a balance comparison: both sides are derived from `totalAssets`.
        // slither-disable-next-line incorrect-equality
        if (assets == 0 || shares == 0) {
            revert ZeroAmount();
        }
        if (msg.sender != owner) {
            _spendAllowance(owner, msg.sender, shares);
        }
        _debit(owner, shares);
        unchecked {
            // `_debit` proved `shares <= balanceOf[owner] <= totalSupply`.
            totalSupply -= shares;
        }
        emit Transfer(owner, address(0), shares);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        _pushAsset(receiver, assets);
    }

    function _transfer(address from, address to, uint256 value) private {
        if (to == address(0)) {
            revert ZeroAddress();
        }
        _debit(from, value);
        unchecked {
            // Total supply is conserved, so after debiting `from`, `balanceOf[to] + value <= totalSupply`.
            balanceOf[to] += value;
        }
        emit Transfer(from, to, value);
    }

    function _debit(address account, uint256 value) private {
        uint256 held = balanceOf[account];
        if (held < value) {
            revert InsufficientShares(account, held, value);
        }
        unchecked {
            balanceOf[account] = held - value;
        }
    }

    function _spendAllowance(address owner, address spender, uint256 value) private {
        uint256 allowed = allowance[owner][spender];
        if (allowed == type(uint256).max) {
            return;
        }
        if (allowed < value) {
            revert InsufficientAllowance(owner, spender, allowed, value);
        }
        unchecked {
            allowance[owner][spender] = allowed - value;
        }
    }

    /// @dev Calls `asset.transferFrom(from, address(this), amount)` in uncommitted memory with a
    ///      bounded 32-byte return copy, accepting success with empty returndata or a `true` word.
    function _pullAsset(address from, uint256 amount) private {
        address underlying = asset;
        bool success;
        /// @solidity memory-safe-assembly
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0x23b872dd)
            mstore(add(ptr, 0x20), from)
            mstore(add(ptr, 0x40), address())
            mstore(add(ptr, 0x60), amount)
            mstore(0x00, 0)
            let ok := call(gas(), underlying, 0, add(ptr, 0x1c), 0x64, 0x00, 0x20)
            let retLen := returndatasize()
            success := and(ok, or(iszero(retLen), and(eq(retLen, 0x20), eq(mload(0x00), 1))))
        }
        if (!success) {
            revert AssetTransferFailed(underlying);
        }
    }

    /// @dev Calls `asset.transfer(to, amount)` in uncommitted memory with a bounded 32-byte
    ///      return copy, accepting success with empty returndata or a `true` word.
    function _pushAsset(address to, uint256 amount) private {
        address underlying = asset;
        bool success;
        /// @solidity memory-safe-assembly
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0xa9059cbb)
            mstore(add(ptr, 0x20), to)
            mstore(add(ptr, 0x40), amount)
            mstore(0x00, 0)
            let ok := call(gas(), underlying, 0, add(ptr, 0x1c), 0x44, 0x00, 0x20)
            let retLen := returndatasize()
            success := and(ok, or(iszero(retLen), and(eq(retLen, 0x20), eq(mload(0x00), 1))))
        }
        if (!success) {
            revert AssetTransferFailed(underlying);
        }
    }

    function _toShares(uint256 assets, bool roundUp) private view returns (uint256) {
        return _mulDiv(assets, totalSupply + 1, totalAssets() + 1, roundUp);
    }

    function _toAssets(uint256 shares, bool roundUp) private view returns (uint256) {
        return _mulDiv(shares, totalAssets() + 1, totalSupply + 1, roundUp);
    }

    /// @dev `x * y / d`, rounded up when `roundUp`; `d` is never zero here (both conversions add
    ///      one), and an overflowing product reverts.
    function _mulDiv(uint256 x, uint256 y, uint256 d, bool roundUp)
        private
        pure
        returns (uint256 q)
    {
        uint256 product = x * y;
        uint256 rem;
        unchecked {
            // Both callers pass `totalAssets() + 1` or `totalSupply + 1`, so `d >= 1`.
            q = product / d;
            rem = product % d;
        }
        if (roundUp && rem != 0) {
            q += 1;
        }
    }

    function _assetDecimals(address underlying) private view returns (uint8) {
        try IProofVaultAssetMetadata(underlying).decimals() returns (uint8 assetDecimals) {
            return assetDecimals;
        } catch {
            return 18;
        }
    }
}
