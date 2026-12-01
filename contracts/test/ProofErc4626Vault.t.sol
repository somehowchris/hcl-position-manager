// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ProofErc4626Vault} from "../fixtures/ProofErc4626Vault.sol";

/// @notice Minimal non-impersonation Foundry cheatcode interface (no caller spoofing).
interface IVaultHevm {
    function assume(bool condition) external pure;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertSelector) external;
    function expectRevert() external;
}

/// @notice Plain ERC-20 asset with a test mint: `transferFrom` spends a real allowance.
contract VaultTestAsset {
    uint8 public immutable decimals;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(uint8 tokenDecimals) {
        decimals = tokenDecimals;
    }

    function mintTo(address account, uint256 amount) external {
        balanceOf[account] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @notice An asset that reports failure with `false` instead of reverting, and has no
///         `decimals()`.
contract FalseReturningAsset {
    function balanceOf(address) external pure returns (uint256) {
        return 0;
    }

    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }

    function transferFrom(address, address, uint256) external pure returns (bool) {
        return false;
    }
}

/// @notice A real caller holding its own assets and shares: every vault call it makes has it as
///         `msg.sender`, so the tests need no impersonation.
contract VaultActor {
    ProofErc4626Vault private immutable _vault;
    VaultTestAsset private immutable _asset;

    constructor(ProofErc4626Vault vault, VaultTestAsset asset) {
        _vault = vault;
        _asset = asset;
    }

    function approveAsset(uint256 amount) external {
        _asset.approve(address(_vault), amount);
    }

    function approveShares(address spender, uint256 shares) external {
        _vault.approve(spender, shares);
    }

    function donate(uint256 amount) external {
        _asset.transfer(address(_vault), amount);
    }

    function deposit(uint256 assets) external returns (uint256) {
        return _vault.deposit(assets, address(this));
    }

    function mint(uint256 shares) external returns (uint256) {
        return _vault.mint(shares, address(this));
    }

    function withdraw(uint256 assets, address receiver, address owner) external returns (uint256) {
        return _vault.withdraw(assets, receiver, owner);
    }

    function redeem(uint256 shares, address receiver, address owner) external returns (uint256) {
        return _vault.redeem(shares, receiver, owner);
    }
}

contract ProofErc4626VaultTest {
    IVaultHevm private constant HEVM =
        IVaultHevm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant ONE = 1e18;
    uint256 private constant FUNDS = 1_000_000 * ONE;

    VaultTestAsset private asset;
    ProofErc4626Vault private vault;
    VaultActor private alice;
    VaultActor private bob;

    function setUp() public {
        asset = new VaultTestAsset(18);
        vault = new ProofErc4626Vault(address(asset));
        alice = new VaultActor(vault, asset);
        bob = new VaultActor(vault, asset);
        asset.mintTo(address(alice), FUNDS);
        asset.mintTo(address(bob), FUNDS);
    }

    // -------------------------------------------------------------------------
    // Construction and metadata
    // -------------------------------------------------------------------------

    function testVaultReportsItsAssetAndMirrorsItsDecimals() public {
        _assertEq(uint160(vault.asset()), uint160(address(asset)), "asset");
        _assertEq(vault.decimals(), 18, "decimals");
        VaultTestAsset sixDecimals = new VaultTestAsset(6);
        _assertEq(new ProofErc4626Vault(address(sixDecimals)).decimals(), 6, "mirrored");
        _assertEq(
            new ProofErc4626Vault(address(new FalseReturningAsset())).decimals(),
            18,
            "an asset without decimals() gives 18"
        );
    }

    function testVaultRefusesAnAssetWithoutCode() public {
        address noCode = address(0xBEEF);
        HEVM.expectRevert(
            abi.encodeWithSelector(ProofErc4626Vault.AssetWithoutCode.selector, noCode)
        );
        new ProofErc4626Vault(noCode);
    }

    // -------------------------------------------------------------------------
    // deposit, mint, withdraw, redeem
    // -------------------------------------------------------------------------

    function testFirstDepositMintsSharesOneToOne() public {
        alice.approveAsset(ONE);
        _assertEq(vault.previewDeposit(ONE), ONE, "preview");
        uint256 shares = alice.deposit(ONE);
        _assertEq(shares, ONE, "shares");
        _assertEq(vault.balanceOf(address(alice)), ONE, "alice shares");
        _assertEq(vault.totalSupply(), ONE, "supply");
        _assertEq(vault.totalAssets(), ONE, "assets");
        _assertEq(asset.balanceOf(address(vault)), ONE, "vault holds the asset");
        _assertEq(asset.allowance(address(alice), address(vault)), 0, "allowance spent");
    }

    function testMintTakesExactlyThePreviewedCost() public {
        _seedAndDonate(ONE, ONE / 3);
        uint256 shares = 5 * ONE / 7;
        uint256 cost = vault.previewMint(shares);
        uint256 before = asset.balanceOf(address(bob));
        bob.approveAsset(cost);
        _assertEq(bob.mint(shares), cost, "mint returns its cost");
        _assertEq(vault.balanceOf(address(bob)), shares, "exactly the shares asked for");
        _assertEq(before - asset.balanceOf(address(bob)), cost, "exactly the previewed cost");
        _assertEq(asset.allowance(address(bob), address(vault)), 0, "an exact approval is used up");
    }

    function testWithdrawPaysExactAssetsAndBurnsThePreviewedShares() public {
        _seedAndDonate(3 * ONE, ONE / 7);
        uint256 assets = ONE + 13;
        uint256 burnt = vault.previewWithdraw(assets);
        uint256 sharesBefore = vault.balanceOf(address(alice));
        uint256 assetsBefore = asset.balanceOf(address(alice));
        _assertEq(alice.withdraw(assets, address(alice), address(alice)), burnt, "returns shares");
        _assertEq(sharesBefore - vault.balanceOf(address(alice)), burnt, "burns the preview");
        _assertEq(asset.balanceOf(address(alice)) - assetsBefore, assets, "pays exactly");
    }

    function testRedeemBurnsExactSharesAndPaysThePreview() public {
        _seedAndDonate(3 * ONE, ONE / 7);
        uint256 shares = ONE / 2 + 1;
        uint256 paid = vault.previewRedeem(shares);
        uint256 sharesBefore = vault.balanceOf(address(alice));
        uint256 assetsBefore = asset.balanceOf(address(alice));
        _assertEq(alice.redeem(shares, address(alice), address(alice)), paid, "returns assets");
        _assertEq(sharesBefore - vault.balanceOf(address(alice)), shares, "burns exactly");
        _assertEq(asset.balanceOf(address(alice)) - assetsBefore, paid, "pays the preview");
    }

    function testRedeemingEverySharePaysOutTheVault() public {
        alice.approveAsset(ONE);
        alice.deposit(ONE);
        alice.redeem(ONE, address(alice), address(alice));
        _assertEq(vault.totalSupply(), 0, "no shares left");
        _assertEq(vault.totalAssets(), 0, "no assets left");
        _assertEq(asset.balanceOf(address(alice)), FUNDS, "alice is whole again");
    }

    function testExitByASpenderUsesTheShareAllowance() public {
        alice.approveAsset(ONE);
        alice.deposit(ONE);
        uint256 burnt = vault.previewWithdraw(ONE / 4);

        HEVM.expectRevert(
            abi.encodeWithSelector(
                ProofErc4626Vault.InsufficientAllowance.selector,
                address(alice),
                address(bob),
                0,
                burnt
            )
        );
        bob.withdraw(ONE / 4, address(bob), address(alice));

        alice.approveShares(address(bob), burnt);
        bob.withdraw(ONE / 4, address(bob), address(alice));
        _assertEq(asset.balanceOf(address(bob)), FUNDS + ONE / 4, "bob received the assets");
        _assertEq(vault.allowance(address(alice), address(bob)), 0, "the allowance was spent");
    }

    function testAnInfiniteShareAllowanceIsNeverSpent() public {
        alice.approveAsset(ONE);
        alice.deposit(ONE);
        alice.approveShares(address(bob), type(uint256).max);
        bob.withdraw(ONE / 4, address(bob), address(alice));
        bob.redeem(ONE / 4, address(bob), address(alice));
        _assertEq(
            vault.allowance(address(alice), address(bob)),
            type(uint256).max,
            "an infinite allowance stays infinite"
        );
        _assertEq(vault.balanceOf(address(alice)), ONE / 2, "both exits burnt alice's shares");
    }

    function testExitBeyondTheOwnersSharesReverts() public {
        alice.approveAsset(ONE);
        alice.deposit(ONE);
        HEVM.expectRevert(
            abi.encodeWithSelector(
                ProofErc4626Vault.InsufficientShares.selector, address(alice), ONE, ONE + 1
            )
        );
        alice.redeem(ONE + 1, address(alice), address(alice));
    }

    function testZeroAmountsAndZeroReceiversRevert() public {
        alice.approveAsset(ONE);
        HEVM.expectRevert(ProofErc4626Vault.ZeroAmount.selector);
        alice.deposit(0);
        HEVM.expectRevert(ProofErc4626Vault.ZeroAmount.selector);
        alice.mint(0);
        HEVM.expectRevert(ProofErc4626Vault.ZeroAddress.selector);
        vault.deposit(ONE, address(0));
        alice.deposit(ONE);
        HEVM.expectRevert(ProofErc4626Vault.ZeroAmount.selector);
        alice.redeem(0, address(alice), address(alice));
        HEVM.expectRevert(ProofErc4626Vault.ZeroAddress.selector);
        alice.withdraw(1, address(0), address(alice));
    }

    function testADepositTooSmallForOneShareReverts() public {
        _seedAndDonate(ONE, 10 * ONE);
        _assertEq(vault.previewDeposit(1), 0, "one wei buys no share");
        bob.approveAsset(1);
        HEVM.expectRevert(ProofErc4626Vault.ZeroAmount.selector);
        bob.deposit(1);
    }

    function testAnAssetThatReturnsFalseIsAFailedTransfer() public {
        FalseReturningAsset falseAsset = new FalseReturningAsset();
        ProofErc4626Vault falseVault = new ProofErc4626Vault(address(falseAsset));
        HEVM.expectRevert(
            abi.encodeWithSelector(
                ProofErc4626Vault.AssetTransferFailed.selector, address(falseAsset)
            )
        );
        falseVault.deposit(ONE, address(this));
    }

    // -------------------------------------------------------------------------
    // Donations
    // -------------------------------------------------------------------------

    function testADonationRaisesTheSharePrice() public {
        alice.approveAsset(ONE);
        alice.deposit(ONE);
        uint256 sharesForOneBefore = vault.previewDeposit(ONE);
        uint256 costOfOneShareBefore = vault.previewMint(ONE);

        bob.donate(ONE);

        _assertEq(vault.totalAssets(), 2 * ONE, "the donation counts as vault assets");
        _assertEq(vault.totalSupply(), ONE, "and mints no shares");
        _assertLt(vault.previewDeposit(ONE), sharesForOneBefore, "a deposit buys fewer shares");
        _assertGt(vault.previewMint(ONE), costOfOneShareBefore, "a share costs more");
        _assertGt(vault.convertToAssets(ONE), ONE, "alice's shares are worth more");
    }

    /// @notice DD-42: the `mint`-based increase approves `previewMint(s)` (plus slippage) at plan
    ///         time; a donation that lifts the cost above that approval makes `mint` revert.
    function testADonationAboveTheExactApprovalMakesMintRevert() public {
        alice.approveAsset(ONE);
        alice.deposit(ONE);
        uint256 shares = vault.previewDeposit(ONE / 2);
        uint256 approved = vault.previewMint(shares);
        bob.approveAsset(approved);

        alice.donate(ONE / 10);

        _assertGt(vault.previewMint(shares), approved, "the donation lifted the cost");
        HEVM.expectRevert(
            abi.encodeWithSelector(ProofErc4626Vault.AssetTransferFailed.selector, address(asset))
        );
        bob.mint(shares);
        _assertEq(vault.balanceOf(address(bob)), 0, "nothing was minted");
    }

    /// @notice A slippage-padded approval leaves a residue once `mint` takes its exact cost: the
    ///         leftover allowance the desired-state engine revokes.
    function testAPaddedApprovalLeavesAResidueAfterMint() public {
        _seedAndDonate(ONE, ONE / 9);
        uint256 shares = ONE / 3;
        uint256 cost = vault.previewMint(shares);
        uint256 padded = cost + cost / 100;
        bob.approveAsset(padded);
        bob.mint(shares);
        _assertEq(asset.allowance(address(bob), address(vault)), padded - cost, "the residue");
    }

    // -------------------------------------------------------------------------
    // Rounding properties (EIP-4626: in the vault's favour)
    // -------------------------------------------------------------------------

    function testFuzzPreviewsRoundInTheVaultsFavour(uint256 seed, uint256 donation, uint256 amount)
        public
    {
        _seedAndDonate(_bound(seed, 1, FUNDS / 2), _bound(donation, 0, FUNDS / 2));
        uint256 x = _bound(amount, 1, type(uint96).max);

        // previewDeposit and previewRedeem round down what the vault gives ...
        uint256 assetsForShares = vault.previewMint(vault.previewDeposit(x));
        _assertLe(assetsForShares, x, "minting a deposit's shares costs no more than it");
        uint256 sharesForAssets = vault.previewWithdraw(vault.previewRedeem(x));
        _assertLe(sharesForAssets, x, "withdrawing a redemption's assets burns no more");
        // ... and previewMint and previewWithdraw round up what it takes.
        _assertGe(vault.previewDeposit(vault.previewMint(x)), x, "a mint's cost buys its shares");
        _assertGe(vault.previewRedeem(vault.previewWithdraw(x)), x, "a withdrawal's shares pay it");
        _assertLe(vault.convertToShares(x), vault.previewWithdraw(x), "down <= up");
        _assertLe(vault.convertToAssets(x), vault.previewMint(x), "down <= up");
    }

    function testFuzzMintThenRedeemNeverProfits(uint256 seed, uint256 donation, uint256 shares)
        public
    {
        _seedAndDonate(_bound(seed, 1, FUNDS / 2), _bound(donation, 0, FUNDS / 2));
        uint256 minted = _bound(shares, 1, FUNDS / 4);
        uint256 cost = vault.previewMint(minted);
        HEVM.assume(cost <= FUNDS);
        bob.approveAsset(cost);
        bob.mint(minted);
        _assertLe(vault.previewRedeem(minted), cost, "a round trip never pays out more");
    }

    /// @dev EIP-4626: `withdraw(maxWithdraw(owner))` must not revert, at any share price.
    function testFuzzMaxWithdrawIsWithdrawable(uint256 seed, uint256 donation, uint256 assets)
        public
    {
        _bobDepositsAfter(seed, donation, assets);
        uint256 shares = vault.balanceOf(address(bob));
        uint256 maxAssets = vault.maxWithdraw(address(bob));
        uint256 burnt = bob.withdraw(maxAssets, address(bob), address(bob));
        _assertLe(burnt, shares, "the withdrawal burns no more than bob holds");
        _assertEq(vault.balanceOf(address(bob)), shares - burnt, "bob keeps the rest");
    }

    /// @dev EIP-4626: `redeem(maxRedeem(owner))` must not revert, at any share price.
    function testFuzzMaxRedeemIsRedeemable(uint256 seed, uint256 donation, uint256 assets) public {
        _bobDepositsAfter(seed, donation, assets);
        uint256 paid = vault.previewRedeem(vault.maxRedeem(address(bob)));
        _assertEq(
            bob.redeem(vault.maxRedeem(address(bob)), address(bob), address(bob)),
            paid,
            "the redemption pays its preview"
        );
        _assertEq(vault.balanceOf(address(bob)), 0, "every share is redeemed");
    }

    // -------------------------------------------------------------------------
    // Share token
    // -------------------------------------------------------------------------

    function testSharesTransferLikeAnErc20() public {
        alice.approveAsset(ONE);
        alice.deposit(ONE);
        alice.approveShares(address(this), ONE / 2);
        vault.transferFrom(address(alice), address(this), ONE / 2);
        vault.transfer(address(bob), ONE / 4);
        _assertEq(vault.balanceOf(address(alice)), ONE / 2, "alice");
        _assertEq(vault.balanceOf(address(this)), ONE / 4, "test");
        _assertEq(vault.balanceOf(address(bob)), ONE / 4, "bob");
        _assertEq(vault.totalSupply(), ONE, "transfers mint nothing");
        HEVM.expectRevert(ProofErc4626Vault.ZeroAddress.selector);
        vault.approve(address(0), 1);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /// @dev Alice deposits `seed`, then donates `donation`, leaving a non-trivial share price.
    function _seedAndDonate(uint256 seed, uint256 donation) private {
        alice.approveAsset(seed);
        alice.deposit(seed);
        if (donation > 0) {
            alice.donate(donation);
        }
    }

    /// @dev After `_seedAndDonate`, bob deposits `assets` (bounded, and large enough for a share).
    function _bobDepositsAfter(uint256 seed, uint256 donation, uint256 assets) private {
        _seedAndDonate(_bound(seed, 1, FUNDS / 2), _bound(donation, 0, FUNDS / 2));
        uint256 deposited = _bound(assets, 1, FUNDS / 2);
        HEVM.assume(vault.previewDeposit(deposited) > 0);
        bob.approveAsset(deposited);
        bob.deposit(deposited);
    }

    /// @dev `x` mapped into `[lo, hi]` (forge-std's `bound` without forge-std).
    function _bound(uint256 x, uint256 lo, uint256 hi) private pure returns (uint256) {
        return lo + x % (hi - lo + 1);
    }

    function _assertEq(uint256 a, uint256 b, string memory what) private pure {
        if (a != b) {
            revert(string.concat("not equal: ", what));
        }
    }

    function _assertLt(uint256 a, uint256 b, string memory what) private pure {
        if (a >= b) {
            revert(string.concat("not less: ", what));
        }
    }

    function _assertGt(uint256 a, uint256 b, string memory what) private pure {
        if (a <= b) {
            revert(string.concat("not greater: ", what));
        }
    }

    function _assertLe(uint256 a, uint256 b, string memory what) private pure {
        if (a > b) {
            revert(string.concat("not at most: ", what));
        }
    }

    function _assertGe(uint256 a, uint256 b, string memory what) private pure {
        if (a < b) {
            revert(string.concat("not at least: ", what));
        }
    }
}
