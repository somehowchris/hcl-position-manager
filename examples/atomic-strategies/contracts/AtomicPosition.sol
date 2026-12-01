// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface Token {
    function balanceOf(address) external view returns (uint256);
    function allowance(address, address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}

interface ScaledToken {
    function scaledBalanceOf(address) external view returns (uint256);
}

interface WrappedEther is Token {
    function deposit() external payable;
}

interface Aave {
    function flashLoanSimple(address receiver, address asset, uint256 amount, bytes calldata data, uint16 referral)
        external;
    function supply(address asset, uint256 amount, address beneficiary, uint16 referral) external;
    function borrow(address asset, uint256 amount, uint256 mode, uint16 referral, address beneficiary) external;
    function repay(address asset, uint256 amount, uint256 mode, address beneficiary) external returns (uint256);
    function withdraw(address asset, uint256 amount, address recipient) external returns (uint256);
    function setUserUseReserveAsCollateral(address asset, bool enabled) external;
    function getReserveAToken(address asset) external view returns (address);
    function getReserveVariableDebtToken(address asset) external view returns (address);
    function getUserAccountData(address account)
        external
        view
        returns (uint256, uint256, uint256, uint256, uint256, uint256);
}

struct Market {
    address loanToken;
    address collateralToken;
    address oracle;
    address irm;
    uint256 lltv;
}

interface Morpho {
    function idToMarketParams(bytes32 id) external view returns (Market memory);
    function position(bytes32 market, address user) external view returns (uint256, uint128, uint128);
    function market(bytes32 id) external view returns (uint128, uint128, uint128, uint128, uint128, uint128);
    function flashLoan(address asset, uint256 assets, bytes calldata data) external;
    function supplyCollateral(Market memory market, uint256 amount, address beneficiary, bytes calldata data) external;
    function withdrawCollateral(Market memory market, uint256 amount, address owner, address recipient) external;
    function borrow(Market memory market, uint256 assets, uint256 shares, address owner, address recipient)
        external
        returns (uint256, uint256);
    function repay(Market memory market, uint256 assets, uint256 shares, address beneficiary, bytes calldata data)
        external
        returns (uint256, uint256);
}

interface Oracle {
    function price() external view returns (uint256);
}

interface SwapRouter {
    struct ExactInput {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }
    function exactInputSingle(ExactInput calldata inputs) external payable returns (uint256);
}

/// A deliberately limited fork experiment. The receiver owns an isolated position and accepts two
/// fixed plans, with no generic calls, delegation or allowance to touch a user's other positions.
contract AtomicPosition {
    enum Mode {
        AaveLoop,
        AaveMorphoLoop
    }
    enum Phase {
        Idle,
        AwaitingCallback,
        InCallback,
        CallbackFinished
    }

    error Unauthorized();
    error UnexpectedCallback();
    error Bounds();
    error TokenOperation();
    error State();

    struct Open {
        uint256 flashAmount;
        uint256 auxiliaryWeth;
        uint256 usdcBuffer;
        uint256 maxPremium;
        uint256 minWethCollateral;
        uint256 maxWethDebt;
        uint256 maxUsdcDebt;
        uint256 minAaveHealth;
        uint256 minMorphoHealth;
        uint256 minAaveUsdcCollateral;
        uint256 aaveWethSupply;
        uint256 minAaveWethCollateral;
        uint256 reserveWethInput;
        uint256 reserveMinUsdc;
        uint256 deadline;
    }

    struct Close {
        uint256 flashAmount;
        uint256 maxPremium;
        uint256 maxWethRepay;
        uint256 maxUsdcRepay;
        uint256 minWethOut;
        uint256 deadline;
    }

    uint256 private constant VARIABLE = 2;
    address public immutable owner;
    Aave public immutable aave;
    Morpho public immutable morpho;
    WrappedEther public immutable weth;
    Token public immutable usdc;
    SwapRouter public immutable router;
    bytes32 public immutable marketId;
    Mode public immutable mode;
    Token private immutable wethSupply;
    Token private immutable usdcSupply;
    Token private immutable wethDebt;
    Market private market;
    Phase private phase;
    bytes32 private armedPayload;
    bool public isOpen;

    constructor(
        Aave aave_,
        Morpho morpho_,
        WrappedEther weth_,
        Token usdc_,
        SwapRouter router_,
        bytes32 marketId_,
        Mode mode_
    ) {
        owner = msg.sender;
        aave = aave_;
        morpho = morpho_;
        weth = weth_;
        usdc = usdc_;
        router = router_;
        mode = mode_;
        marketId = marketId_;
        wethSupply = Token(aave_.getReserveAToken(address(weth_)));
        usdcSupply = Token(aave_.getReserveAToken(address(usdc_)));
        wethDebt = Token(aave_.getReserveVariableDebtToken(address(weth_)));
        if (mode_ == Mode.AaveMorphoLoop) {
            market = morpho_.idToMarketParams(marketId_);
            if (market.loanToken != address(usdc_) || market.collateralToken != address(weth_)) {
                revert Bounds();
            }
        }
    }

    function open(Open calldata request) external payable {
        if (msg.sender != owner) revert Unauthorized();
        if (isOpen || msg.value == 0 || request.deadline < block.timestamp) revert State();
        if (
            mode == Mode.AaveLoop && (request.auxiliaryWeth != 0 || request.usdcBuffer != 0 || request.maxUsdcDebt != 0)
        ) {
            revert Bounds();
        }
        weth.deposit{value: msg.value}();
        _flash(true, request.flashAmount, request.maxPremium, abi.encode(request, msg.value));
        (,,,,, uint256 health) = aave.getUserAccountData(address(this));
        if (health < request.minAaveHealth || wethDebt.balanceOf(address(this)) > request.maxWethDebt) {
            revert Bounds();
        }
        if (mode == Mode.AaveLoop && wethSupply.balanceOf(address(this)) < request.minWethCollateral) {
            revert Bounds();
        }
        if (mode == Mode.AaveMorphoLoop) {
            (uint256 due, uint256 morphoHealth) = _morphoRisk();
            if (
                due > request.maxUsdcDebt || morphoHealth < request.minMorphoHealth
                    || usdcSupply.balanceOf(address(this)) < request.minAaveUsdcCollateral
                    || wethSupply.balanceOf(address(this)) < request.minAaveWethCollateral
            ) revert Bounds();
        }
        isOpen = true;
    }

    function close(Close calldata request) external {
        if (msg.sender != owner) revert Unauthorized();
        if (!isOpen || request.deadline < block.timestamp) revert State();
        _flash(false, request.flashAmount, request.maxPremium, abi.encode(request));
        (, uint128 borrowShares, uint128 collateral) = morpho.position(marketId, address(this));
        if (
            wethDebt.balanceOf(address(this)) != 0 || wethSupply.balanceOf(address(this)) != 0
                || usdcSupply.balanceOf(address(this)) != 0 || borrowShares != 0 || collateral != 0
        ) revert State();
        uint256 out = weth.balanceOf(address(this));
        if (out < request.minWethOut) revert Bounds();
        isOpen = false;
        _send(weth, out);
        _send(usdc, usdc.balanceOf(address(this)));
    }

    function _flash(bool opening, uint256 amount, uint256 maxPremium, bytes memory payload) private {
        if (phase != Phase.Idle || amount == 0) revert State();
        bytes memory data = abi.encode(opening, amount, maxPremium, payload);
        armedPayload = keccak256(data);
        phase = Phase.AwaitingCallback;
        if (mode == Mode.AaveLoop) {
            aave.flashLoanSimple(address(this), address(weth), amount, data, 0);
            _approve(weth, address(aave), 0);
        } else {
            morpho.flashLoan(address(usdc), amount, data);
            _approve(usdc, address(morpho), 0);
        }
        if (phase != Phase.CallbackFinished) revert UnexpectedCallback();
        delete armedPayload;
        phase = Phase.Idle;
    }

    function executeOperation(address asset, uint256 amount, uint256 premium, address initiator, bytes calldata data)
        external
        returns (bool)
    {
        if (
            mode != Mode.AaveLoop || msg.sender != address(aave) || initiator != address(this) || asset != address(weth)
        ) revert UnexpectedCallback();
        _callback(weth, amount, premium, data);
        return true;
    }

    function onMorphoFlashLoan(uint256 amount, bytes calldata data) external {
        if (mode != Mode.AaveMorphoLoop || msg.sender != address(morpho)) revert UnexpectedCallback();
        _callback(usdc, amount, 0, data);
    }

    function _callback(Token asset, uint256 amount, uint256 premium, bytes calldata data) private {
        if (phase != Phase.AwaitingCallback || keccak256(data) != armedPayload) revert UnexpectedCallback();
        (bool opening, uint256 committedAmount, uint256 maxPremium, bytes memory payload) =
            abi.decode(data, (bool, uint256, uint256, bytes));
        if (committedAmount != amount || premium > maxPremium) revert Bounds();
        phase = Phase.InCallback;
        if (opening) {
            (Open memory request, uint256 seed) = abi.decode(payload, (Open, uint256));
            _open(request, seed, amount + premium);
        } else {
            _close(abi.decode(payload, (Close)));
        }
        if (asset.balanceOf(address(this)) < amount + premium) revert Bounds();
        _approve(asset, msg.sender, amount + premium);
        phase = Phase.CallbackFinished;
    }

    function _open(Open memory request, uint256 seed, uint256 obligation) private {
        if (mode == Mode.AaveLoop) {
            uint256 supplied = seed + request.flashAmount;
            _approve(weth, address(aave), supplied);
            aave.supply(address(weth), supplied, address(this), 0);
            aave.borrow(address(weth), obligation, VARIABLE, 0, address(this));
        } else {
            _approve(weth, address(router), request.reserveWethInput);
            router.exactInputSingle(
                SwapRouter.ExactInput(
                    address(weth),
                    address(usdc),
                    500,
                    address(this),
                    request.reserveWethInput,
                    request.reserveMinUsdc,
                    0
                )
            );
            _approve(weth, address(router), 0);
            _approve(weth, address(aave), request.aaveWethSupply);
            aave.supply(address(weth), request.aaveWethSupply, address(this), 0);
            _approve(usdc, address(aave), request.flashAmount);
            aave.supply(address(usdc), request.flashAmount, address(this), 0);
            aave.setUserUseReserveAsCollateral(address(usdc), false);
            aave.borrow(address(weth), request.auxiliaryWeth, VARIABLE, 0, address(this));
            uint256 supplied = seed - request.reserveWethInput - request.aaveWethSupply + request.auxiliaryWeth;
            if (supplied < request.minWethCollateral) revert Bounds();
            _approve(weth, address(morpho), supplied);
            morpho.supplyCollateral(market, supplied, address(this), "");
            uint256 borrowed = obligation + request.usdcBuffer;
            if (borrowed > request.maxUsdcDebt) revert Bounds();
            morpho.borrow(market, borrowed, 0, address(this), address(this));
        }
    }

    function _close(Close memory request) private {
        if (mode == Mode.AaveMorphoLoop) {
            (, uint128 shares, uint128 collateral) = morpho.position(marketId, address(this));
            _approve(usdc, address(morpho), request.maxUsdcRepay);
            (uint256 paid,) = morpho.repay(market, 0, shares, address(this), "");
            if (paid > request.maxUsdcRepay) revert Bounds();
            _approve(usdc, address(morpho), 0);
            morpho.withdrawCollateral(market, collateral, address(this), address(this));
        }

        uint256 due = wethDebt.balanceOf(address(this));
        if (due > request.maxWethRepay) revert Bounds();
        _approve(weth, address(aave), request.maxWethRepay);
        aave.repay(address(weth), type(uint256).max, VARIABLE, address(this));
        _approve(weth, address(aave), 0);
        aave.withdraw(address(weth), type(uint256).max, address(this));
        if (mode == Mode.AaveMorphoLoop) {
            aave.withdraw(address(usdc), type(uint256).max, address(this));
        }
    }

    function fingerprint() external view returns (uint256, uint256, uint256, uint256, uint256, uint128, uint128, bool) {
        (, uint128 shares, uint128 collateral) = morpho.position(marketId, address(this));
        return (
            ScaledToken(address(wethSupply)).scaledBalanceOf(address(this)),
            ScaledToken(address(usdcSupply)).scaledBalanceOf(address(this)),
            ScaledToken(address(wethDebt)).scaledBalanceOf(address(this)),
            weth.balanceOf(address(this)),
            usdc.balanceOf(address(this)),
            shares,
            collateral,
            isOpen
        );
    }

    function balances() external view returns (uint256, uint256, uint256, uint256, uint256) {
        (, uint128 shares, uint128 collateral) = morpho.position(marketId, address(this));
        return (
            wethSupply.balanceOf(address(this)),
            usdcSupply.balanceOf(address(this)),
            wethDebt.balanceOf(address(this)),
            shares,
            collateral
        );
    }

    function _morphoRisk() private view returns (uint256 due, uint256 health) {
        (, uint128 shares, uint128 collateral) = morpho.position(marketId, address(this));
        (,, uint128 totalAssets, uint128 totalShares,,) = morpho.market(marketId);
        // Morpho Blue's virtual assets and shares with conservative repay rounding.
        uint256 denominator = uint256(totalShares) + 1e6;
        due = (uint256(shares) * (uint256(totalAssets) + 1) + denominator - 1) / denominator;
        uint256 loanValue = uint256(collateral) * Oracle(market.oracle).price() / 1e36;
        health = due == 0 ? type(uint256).max : loanValue * market.lltv / due;
    }

    function _approve(Token token, address spender, uint256 amount) private {
        if (!token.approve(spender, amount)) revert TokenOperation();
    }

    function _send(Token token, uint256 amount) private {
        if (amount != 0 && !token.transfer(owner, amount)) revert TokenOperation();
    }
}
