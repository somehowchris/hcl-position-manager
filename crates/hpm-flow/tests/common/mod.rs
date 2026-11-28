//! Shared real `hpm-lowering` + `hpm-sim` (REVM 42) + compiled Solidity bytecode fixtures
//! for end-to-end `hpm-hcl -> hpm-flow -> hpm-lowering -> hpm-sim -> approval` tests (`B2`/`M7`).

#![expect(
    clippy::redundant_pub_crate,
    reason = "private integration-test fixture module uses pub(super) for workspace unreachable_pub"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use alloy_primitives::{Address, B256, U256, address, keccak256};
use alloy_sol_types::{SolCall, sol};
use hpm_domain::{
    AssetId, AtomicBundle, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
    SimulationCertificate,
};
use hpm_lowering::{
    AtomicityRequirement, BalanceFloorCheck, CallFailureMode, CallKind, CallerContextRequirement,
    CodehashCheck, LoweringCall, LoweringPolicy, LoweringRequest, PostConditionBundle,
    PostConditionGuardSpec, ReturnCaptureMode, SealedBundle, assertPostConditionsCall,
    attach_sealed_to_atomic_bundle, build_post_condition_guard_spec, lower_bundle,
};
use hpm_registry::ContractRegistry;
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    BASE_BERYL_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT,
    BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb, OfflineWitnessSnapshot,
    PostConditionEnforcement, RegistryEnforcement, SimBackendDb, SimulationBlockMode,
    SimulationRequest, Simulator, WitnessMissPolicy, runtime_codehash,
};

/// Deployed immutable `HpmPostConditionGuard` test address.
pub(super) const GUARD_ADDR: Address = address!("9999999999999999999999999999999999999999");
/// Deployed Multicall3 forwarding stub test address (distinct from manifest Multicall3).
pub(super) const MC3_STUB_ADDR: Address = address!("8000000000000000000000000000000000000008");
/// Minimal state-writing action contract (`PUSH1 1; PUSH1 0; SSTORE; STOP`).
const ACTION_ADDR: Address = address!("7000000000000000000000000000000000000007");
const ACTION_BYTECODE: [u8; 6] = [0x60, 0x01, 0x60, 0x00, 0x55, 0x00];
/// Block coinbase address seeded in `OfflineWitnessSnapshot`.
pub(super) const COINBASE: Address = address!("3333333333333333333333333333333333333333");

/// Compiled Solidity runtime bytecode hex for `HpmPostConditionGuard.json` matching
/// `hpm_sim::CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`.
pub(super) const HPM_POST_CONDITION_GUARD_HEX: &str = "608060405234801561000f575f5ffd5b50600436106100a6575f3560e01c806373fd0fbc1161006e57806373fd0fbc1461012457806381047eb414610137578063adb01de91461014a578063b60e950b1461017f578063b6514d5614610192578063f2a0d427146101a5575f5ffd5b8063047aae35146100aa578063121d8c02146100bf57806319e01d43146100d257806329364b22146100fe57806337086faf14610111575b5f5ffd5b6100bd6100b8366004611665565b6101b8565b005b6100bd6100cd36600461172f565b6101de565b6100e063059659e960e41b81565b6040516001600160e01b031990911681526020015b60405180910390f35b6100bd61010c36600461176d565b6101ec565b6100bd61011f36600461181c565b6101f6565b6100bd61013236600461184e565b610200565b6100bd61014536600461172f565b61021e565b6101717fc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a47081565b6040519081526020016100f5565b61017161018d3660046118c2565b610228565b6100bd6101a03660046118f9565b61023c565b6100bd6101b3366004611937565b61031e565b6101c28686610327565b6101cc84846103c8565b6101d682826106c3565b505050505050565b6101e882826108dd565b5050565b6101e88282610aa4565b6101e88282610c97565b61020a8686610d48565b6102148484610f0a565b6101d68282611123565b6101e8828261128e565b5f6102338383611320565b90505b92915050565b61024681356113d4565b61025b610256602083018361194e565b610327565b61027061026b6040830183611993565b6103c8565b61028561028060608301836119d7565b6106c3565b61029a61029560808301836119d7565b61128e565b6102af6102aa60a0830183611a1b565b610c97565b6102c46102bf60c0830183611a60565b610aa4565b6102d96102d460e08301836119d7565b6108dd565b6102ef6102ea610100830183611a1b565b610d48565b610305610300610120830183611a1b565b610f0a565b61031b6103166101408301836119d7565b611123565b50565b61031b816113d4565b805f5b818110156103c2573684848381811061034557610345611aa4565b6040029190910191505f905061035e6020830183611ab8565b6001600160a01b031603610385576040516342bcdf7f60e11b815260040160405180910390fd5b61039f6103956020830183611ab8565b82602001356113fe565b6103b96103af6020830183611ab8565b8260200135611453565b5060010161032a565b50505050565b805f5b818110156103c257368484838181106103e6576103e6611aa4565b60c0029190910191505f90506103ff6020830183611ab8565b6001600160a01b0316148061042b57505f6104206080830160608401611ab8565b6001600160a01b0316145b15610449576040516342bcdf7f60e11b815260040160405180910390fd5b6104596103956020830183611ab8565b61047661046c6080830160608401611ab8565b82608001356113fe565b6104936104896080830160608401611ab8565b8260a001356113fe565b5f6104a46060830160408401611ad3565b6001600160e01b031916036104f4576104c06020820182611ab8565b6104d06060830160408401611ad3565b6040516355b0d6fb60e01b81526004016104eb929190611afa565b60405180910390fd5b6105046103af6020830183611ab8565b5f61052a6105156020840184611ab8565b6105256060850160408601611ad3565b6114d1565b905061053c6080830160608401611ab8565b6001600160a01b0316816001600160a01b0316146105a6576105616020830183611ab8565b6105716080840160608501611ab8565b6040516327c8cd2b60e11b81526001600160a01b039283166004820152908216602482015290821660448201526064016104eb565b6105c36105b96080840160608501611ab8565b8360800135611453565b5f6105d46080840160608501611ab8565b6001600160a01b0316635c60da1b6040518163ffffffff1660e01b8152600401602060405180830381865afa15801561060f573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906106339190611b1d565b9050806001600160a01b03163b5f0361066a5760405163d54797cf60e01b81526001600160a01b03821660048201526024016104eb565b6001600160a01b0381163f60a084013581146106b4576106906080850160608601611ab8565b828560a00135836040516301122a5d60e61b81526004016104eb9493929190611b38565b846001019450505050506103cb565b805f5b818110156103c257368484838181106106e1576106e1611aa4565b6060029190910191505f90506106fa6020830183611ab8565b6001600160a01b031603610721576040516342bcdf7f60e11b815260040160405180910390fd5b61073b6107316020830183611ab8565b82604001356113fe565b6107486020820182611ab8565b6001600160a01b03163b5f0361078a576107656020820182611ab8565b60405163d54797cf60e01b81526001600160a01b0390911660048201526024016104eb565b5f6107986020830183611ab8565b6001600160a01b031663cdffacc66107b66040850160208601611ad3565b6040516001600160e01b031960e084901b81168252919091166004820152602401602060405180830381865afa1580156107f2573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906108169190611b1d565b9050806001600160a01b03163b5f0361084d5760405163d54797cf60e01b81526001600160a01b03821660048201526024016104eb565b6001600160a01b0381163f604083013581146108cf576108706020840184611ab8565b6108806040850160208601611ad3565b60408051630d76350b60e01b81526001600160a01b0393841660048201526001600160e01b0319909216602483015291841660448201529084013560648201526084810182905260a4016104eb565b8360010193505050506106c6565b805f5b818110156103c257368484838181106108fb576108fb611aa4565b6060029190910191505f90506109146020830183611ab8565b6001600160a01b0316148061094057505f6109356040830160208401611ab8565b6001600160a01b0316145b8061096257505f6109576060830160408401611ab8565b6001600160a01b0316145b15610980576040516342bcdf7f60e11b815260040160405180910390fd5b5f61098e6020830183611ab8565b6001600160a01b031663dd62ed3e6109ac6040850160208601611ab8565b6109bc6060860160408701611ab8565b6040516001600160e01b031960e085901b1681526001600160a01b03928316600482015291166024820152604401602060405180830381865afa158015610a05573d5f5f3e3d5ffd5b505050506040513d601f19601f82011682018060405250810190610a299190611b61565b90508015610a9a57610a3e6020830183611ab8565b610a4e6040840160208501611ab8565b610a5e6060850160408601611ab8565b60405163514a9dcb60e11b81526001600160a01b03938416600482015291831660248301529091166044820152606481018290526084016104eb565b50506001016108e0565b805f5b818110156103c25736848483818110610ac257610ac2611aa4565b905060a0020190505f8160600135118015610ae057505f8160800135115b15610b2957610af26020820182611ab8565b610b026040830160208401611ab8565b82606001358360800135604051630459708960e01b81526004016104eb9493929190611b38565b5f610b4f610b3a6020840184611ab8565b610b4a6040850160208601611ab8565b611320565b905081604001358110610bbf575f610b6b604084013583611b78565b90508260600135811015610bb957610b866020840184611ab8565b610b966040850160208601611ab8565b84606001358360405163021aa0ab60e51b81526004016104eb9493929190611b38565b50610c8d565b606082013515610c2e57610bd66020830183611ab8565b610be66040840160208501611ab8565b6040805163e9979eb560e01b81526001600160a01b0393841660048201529290911660248301528301356044820152606481018290526060830135608482015260a4016104eb565b5f610c3d826040850135611b78565b90508260800135811115610c8b57610c586020840184611ab8565b610c686040850160208601611ab8565b8460800135836040516345927ce160e11b81526004016104eb9493929190611b38565b505b5050600101610aa7565b805f5b818110156103c25736848483818110610cb557610cb5611aa4565b6080029190910191505f9050610cd1610b3a6020840184611ab8565b90508160400135811015610d3e575f610cee826040850135611b78565b90508260600135811115610d3c57610d096020840184611ab8565b610d196040850160208601611ab8565b8460600135836040516345927ce160e11b81526004016104eb9493929190611b38565b505b5050600101610c9a565b805f5b818110156103c25736848483818110610d6657610d66611aa4565b6080029190910191505f9050610d7f6020830183611ab8565b6001600160a01b03161480610dab57505f610da06040830160208401611ab8565b6001600160a01b0316145b15610dc9576040516342bcdf7f60e11b815260040160405180910390fd5b5f80610dd86020840184611ab8565b6001600160a01b031663bf92857c610df66040860160208701611ab8565b6040516001600160e01b031960e084901b1681526001600160a01b03909116600482015260240160c060405180830381865afa158015610e38573d5f5f3e3d5ffd5b505050506040513d601f19601f82011682018060405250810190610e5c9190611b97565b95505050509250508260400135811015610eb057610e7d6020840184611ab8565b610e8d6040850160208601611ab8565b84604001358360405163d29bf3c760e01b81526004016104eb9493929190611b38565b8260600135821115610efc57610ec96020840184611ab8565b610ed96040850160208601611ab8565b846060013584604051633de0d94f60e21b81526004016104eb9493929190611b38565b836001019350505050610d4b565b805f5b818110156103c25736848483818110610f2857610f28611aa4565b6080029190910191505f9050610f416020830183611ab8565b6001600160a01b03161480610f6d57505f610f626040830160208401611ab8565b6001600160a01b0316145b15610f8b576040516342bcdf7f60e11b815260040160405180910390fd5b5f8080610f9b6020850185611ab8565b6001600160a01b0316635ec88c79610fb96040870160208801611ab8565b6040516001600160e01b031960e084901b1681526001600160a01b039091166004820152602401606060405180830381865afa158015610ffb573d5f5f3e3d5ffd5b505050506040513d601f19601f8201168201806040525081019061101f9190611bdd565b925092509250825f1461107c576110396020850185611ab8565b6110496040860160208701611ab8565b60405163c71865e360e01b81526001600160a01b03928316600482015291166024820152604481018490526064016104eb565b83606001358111156110c8576110956020850185611ab8565b6110a56040860160208701611ab8565b856060013583604051630ef5403360e11b81526004016104eb9493929190611b38565b8360400135821015611114576110e16020850185611ab8565b6110f16040860160208701611ab8565b85604001358460405163850c84a760e01b81526004016104eb9493929190611b38565b84600101945050505050610f0d565b805f5b818110156103c2573684848381811061114157611141611aa4565b6060029190910191505f905061115a6020830183611ab8565b6001600160a01b0316148061118657505f61117b6040830160208401611ab8565b6001600160a01b0316145b156111a4576040516342bcdf7f60e11b815260040160405180910390fd5b5f6111b26020830183611ab8565b6001600160a01b03166370a082316111d06040850160208601611ab8565b6040516001600160e01b031960e084901b1681526001600160a01b039091166004820152602401602060405180830381865afa158015611212573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906112369190611b61565b90508160400135811115611284576112516020830183611ab8565b6112616040840160208501611ab8565b836040013583604051633de0d94f60e21b81526004016104eb9493929190611b38565b5050600101611126565b805f5b818110156103c257368484838181106112ac576112ac611aa4565b6060029190910191505f90506112c8610b3a6020840184611ab8565b90508160400135811015611316576112e36020830183611ab8565b6112f36040840160208501611ab8565b8360400135836040516379454b1960e11b81526004016104eb9493929190611b38565b5050600101611291565b5f6001600160a01b038216611348576040516342bcdf7f60e11b815260040160405180910390fd5b6001600160a01b038316156113c4576040516370a0823160e01b81526001600160a01b0383811660048301528416906370a0823190602401602060405180830381865afa15801561139b573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906113bf9190611b61565b610233565b506001600160a01b031631919050565b8042111561031b576040516302a07ebf60e31b8152426004820152602481018290526044016104eb565b80158061142a57507fc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a47081145b156101e85760405163cb0492bd60e01b81526001600160a01b03831660048201526024016104eb565b816001600160a01b03163b5f036114885760405163d54797cf60e01b81526001600160a01b03831660048201526024016104eb565b6001600160a01b0382163f8181146114cc5760405163d470790560e01b81526001600160a01b038416600482015260248101839052604481018290526064016104eb565b505050565b60408051600481526024810182526020810180516001600160e01b03166001600160e01b0319851617905290515f91829182916001600160a01b038716916115199190611c08565b5f60405180830381855afa9150503d805f8114611551576040519150601f19603f3d011682016040523d82523d5f602084013e611556565b606091505b509150915081158061156a57508051602014155b1561158c5784846040516355b0d6fb60e01b81526004016104eb929190611afa565b5f818060200190518101906115a19190611b61565b90508015806115b3575060a081901c15155b156115d55785856040516355b0d6fb60e01b81526004016104eb929190611afa565b95945050505050565b5f5f83601f8401126115ee575f5ffd5b5081356001600160401b03811115611604575f5ffd5b60208301915083602060c08302850101111561161e575f5ffd5b9250929050565b5f5f83601f840112611635575f5ffd5b5081356001600160401b0381111561164b575f5ffd5b60208301915083602060608302850101111561161e575f5ffd5b5f5f5f5f5f5f6060878903121561167a575f5ffd5b86356001600160401b0381111561168f575f5ffd5b8701601f8101891361169f575f5ffd5b80356001600160401b038111156116b4575f5ffd5b8960208260061b84010111156116c8575f5ffd5b6020918201975095508701356001600160401b038111156116e7575f5ffd5b6116f389828a016115de565b90955093505060408701356001600160401b03811115611711575f5ffd5b61171d89828a01611625565b979a9699509497509295939492505050565b5f5f60208385031215611740575f5ffd5b82356001600160401b03811115611755575f5ffd5b61176185828601611625565b90969095509350505050565b5f5f6020838503121561177e575f5ffd5b82356001600160401b03811115611793575f5ffd5b8301601f810185136117a3575f5ffd5b80356001600160401b038111156117b8575f5ffd5b85602060a0830284010111156117cc575f5ffd5b6020919091019590945092505050565b5f5f83601f8401126117ec575f5ffd5b5081356001600160401b03811115611802575f5ffd5b6020830191508360208260071b850101111561161e575f5ffd5b5f5f6020838503121561182d575f5ffd5b82356001600160401b03811115611842575f5ffd5b611761858286016117dc565b5f5f5f5f5f5f60608789031215611863575f5ffd5b86356001600160401b03811115611878575f5ffd5b61188489828a016117dc565b90975095505060208701356001600160401b038111156118a2575f5ffd5b6116f389828a016117dc565b6001600160a01b038116811461031b575f5ffd5b5f5f604083850312156118d3575f5ffd5b82356118de816118ae565b915060208301356118ee816118ae565b809150509250929050565b5f60208284031215611909575f5ffd5b81356001600160401b0381111561191e575f5ffd5b82016101608185031215611930575f5ffd5b9392505050565b5f60208284031215611947575f5ffd5b5035919050565b5f5f8335601e19843603018112611963575f5ffd5b8301803591506001600160401b0382111561197c575f5ffd5b6020019150600681901b360382131561161e575f5ffd5b5f5f8335601e198436030181126119a8575f5ffd5b8301803591506001600160401b038211156119c1575f5ffd5b602001915060c08102360382131561161e575f5ffd5b5f5f8335601e198436030181126119ec575f5ffd5b8301803591506001600160401b03821115611a05575f5ffd5b602001915060608102360382131561161e575f5ffd5b5f5f8335601e19843603018112611a30575f5ffd5b8301803591506001600160401b03821115611a49575f5ffd5b6020019150600781901b360382131561161e575f5ffd5b5f5f8335601e19843603018112611a75575f5ffd5b8301803591506001600160401b03821115611a8e575f5ffd5b602001915060a08102360382131561161e575f5ffd5b634e487b7160e01b5f52603260045260245ffd5b5f60208284031215611ac8575f5ffd5b8135611930816118ae565b5f60208284031215611ae3575f5ffd5b81356001600160e01b031981168114611930575f5ffd5b6001600160a01b039290921682526001600160e01b031916602082015260400190565b5f60208284031215611b2d575f5ffd5b8151611930816118ae565b6001600160a01b0394851681529290931660208301526040820152606081019190915260800190565b5f60208284031215611b71575f5ffd5b5051919050565b8181038181111561023657634e487b7160e01b5f52601160045260245ffd5b5f5f5f5f5f5f60c08789031215611bac575f5ffd5b50508451602086015160408701516060880151608089015160a090990151939a929950909790965094509092509050565b5f5f5f60608486031215611bef575f5ffd5b5050815160208301516040909301519094929350919050565b5f82518060208501845e5f92019182525091905056fea264697066735822122048450fbce3d9329f73f97c5fe466a21f7f560ea5f2add15ac8f6f4956eb82efa64736f6c63430008270033";

/// Compiled Solidity runtime bytecode hex for `MockERC20.json`.
pub(super) const MOCK_ERC20_HEX: &str = "608060405234801561000f575f5ffd5b5060043610610055575f3560e01c80630b0a49c81461005957806370a082311461006e578063da46098c146100a8578063dd62ed3e146100e1578063e30443bc146100f4575b5f5ffd5b61006c6100673660046101f2565b61011d565b005b61009661007c366004610231565b6001600160a01b03165f9081526020819052604090205490565b60405190815260200160405180910390f35b61006c6100b6366004610251565b6001600160a01b039283165f9081526001602090815260408083209490951682529290925291902055565b6100966100ef36600461028b565b6101ab565b61006c6101023660046102bc565b6001600160a01b039091165f90815260208190526040902055565b5f61271061012b83856102f8565b610135919061030f565b9050825f5f876001600160a01b03166001600160a01b031681526020019081526020015f205f828254610168919061032e565b909155506101789050818461032e565b6001600160a01b0385165f908152602081905260408120805490919061019f908490610341565b90915550505050505050565b6001600160a01b038083165f908152600160209081526040808320938516835292905220545b92915050565b80356001600160a01b03811681146101ed575f5ffd5b919050565b5f5f5f5f60808587031215610205575f5ffd5b61020e856101d7565b935061021c602086016101d7565b93969395505050506040820135916060013590565b5f60208284031215610241575f5ffd5b61024a826101d7565b9392505050565b5f5f5f60608486031215610263575f5ffd5b61026c846101d7565b925061027a602085016101d7565b929592945050506040919091013590565b5f5f6040838503121561029c575f5ffd5b6102a5836101d7565b91506102b3602084016101d7565b90509250929050565b5f5f604083850312156102cd575f5ffd5b6102d6836101d7565b946020939093013593505050565b634e487b7160e01b5f52601160045260245ffd5b80820281158282048414176101d1576101d16102e4565b5f8261032957634e487b7160e01b5f52601260045260245ffd5b500490565b818103818111156101d1576101d16102e4565b808201808211156101d1576101d16102e456fea2646970667358221220809c8f2bc9cae59657b52512b70612a49700bd1486b8cf7e983dde963dbf50ee64736f6c63430008270033";

sol! {
    struct Mc3RetItem {
        bool success;
        bytes returnData;
    }
}

pub(super) fn test_registry() -> Result<&'static ContractRegistry, String> {
    static REGISTRY: OnceLock<Result<ContractRegistry, String>> = OnceLock::new();
    let res = REGISTRY.get_or_init(|| {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        ContractRegistry::load_from_dir(&dir).map_err(|e| format!("registry load: {e:?}"))
    });
    res.as_ref().map_err(Clone::clone)
}

pub(super) fn default_mandate() -> Result<RiskMandate, String> {
    let mut chains = BTreeSet::new();
    chains.insert(Chain::EthereumMainnet);
    chains.insert(Chain::Base);
    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::Weth);
    let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
        .map_err(|e| format!("{e:?}"))?;
    Ok(RiskMandate {
        name: "flow-e2e-mandate".to_owned(),
        chains,
        protocols,
        max_slippage_bps: Bps::new(50).map_err(|e| format!("{e:?}"))?,
        max_drain_bps: Bps::new(500).map_err(|e| format!("{e:?}"))?,
        health,
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    })
}

pub(super) const fn snapshot_header_for(chain: Chain) -> SnapshotHeader {
    match chain {
        Chain::Base => SnapshotHeader {
            chain: Chain::Base,
            block_number: 47_000_000,
            block_hash: B256::repeat_byte(0xBB),
            parent_hash: B256::repeat_byte(0xBA),
            state_root: B256::repeat_byte(0xBC),
            timestamp: BASE_BERYL_TIMESTAMP + 3_600,
            base_fee_per_gas: 5_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x88)),
        },
        _ => SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 25_800_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xA9),
            state_root: B256::repeat_byte(0xAB),
            timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(50_000_000),
            prevrandao: Some(B256::repeat_byte(0x77)),
        },
    }
}

pub(super) fn mapping_slot_address(key: Address, slot: u64) -> U256 {
    let mut preimage = [0u8; 64];
    if let Some(dst) = preimage.get_mut(12..32) {
        dst.copy_from_slice(key.as_slice());
    }
    if let Some(dst) = preimage.get_mut(56..64) {
        dst.copy_from_slice(&slot.to_be_bytes());
    }
    U256::from_be_bytes(keccak256(preimage).0)
}

fn push_bytes_to_mem(code: &mut Vec<u8>, data: &[u8]) -> Result<(), String> {
    for (i, chunk) in data.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        if let Some(dst) = word.get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        code.push(0x7F);
        code.extend_from_slice(&word);
        let offset = u16::try_from(i.saturating_mul(32)).map_err(|e| format!("{e:?}"))?;
        code.push(0x61);
        code.extend_from_slice(&offset.to_be_bytes());
        code.push(0x52);
    }
    Ok(())
}

fn build_mc3_forwarding_bytecode(
    action_target: Address,
    guard_target: Address,
    guard_calldata: &[u8],
) -> Result<Vec<u8>, String> {
    let ok_mc3_ret = alloy_sol_types::SolValue::abi_encode(&vec![
        Mc3RetItem {
            success: true,
            returnData: alloy_primitives::Bytes::new(),
        },
        Mc3RetItem {
            success: true,
            returnData: alloy_primitives::Bytes::new(),
        },
    ]);
    let mut code = Vec::new();
    // 1. Real state-writing CALL to `action_target`.
    code.extend_from_slice(&[
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
    ]);
    code.extend_from_slice(action_target.as_slice());
    code.extend_from_slice(&[0x5A, 0xF1, 0x50]);
    // 2. Mandatory terminal STATICCALL (0xFA) to `HpmPostConditionGuard` with `guard_calldata`.
    push_bytes_to_mem(&mut code, guard_calldata)?;
    let args_len = u16::try_from(guard_calldata.len())
        .map_err(|e| format!("{e:?}"))?
        .to_be_bytes();
    code.extend_from_slice(&[
        0x60,
        0x00,
        0x60,
        0x00,
        0x61,
        args_len[0],
        args_len[1],
        0x60,
        0x00,
        0x73,
    ]);
    code.extend_from_slice(guard_target.as_slice());
    code.extend_from_slice(&[
        0x5A, 0xFA, 0x61, 0x00, 0x00, 0x57, 0x60, 0x00, 0x60, 0x00, 0xFD,
    ]);
    let patch_pos = code.len().saturating_sub(8);
    let ok_pc = u16::try_from(code.len()).map_err(|e| format!("{e:?}"))?;
    if let Some(slot) = code.get_mut(patch_pos..patch_pos.saturating_add(2)) {
        slot.copy_from_slice(&ok_pc.to_be_bytes());
    }
    code.push(0x5B);
    push_bytes_to_mem(&mut code, &ok_mc3_ret)?;
    let ret_len = u16::try_from(ok_mc3_ret.len())
        .map_err(|e| format!("{e:?}"))?
        .to_be_bytes();
    code.extend_from_slice(&[0x61, ret_len[0], ret_len[1], 0x60, 0x00, 0xF3]);
    Ok(code)
}

/// Real `hpm-lowering` + real `hpm-sim` (REVM 42) execution result for a planned `AtomicBundle`.
pub(super) struct RealSimulatedBundle {
    pub(super) sealed: SealedBundle,
    pub(super) certificate: SimulationCertificate,
    pub(super) expected_approval_digest: B256,
    pub(super) valid_now_secs: u64,
    pub(super) expires_at_unix_secs: u64,
}

/// Builds a default `assertPostConditions` guard spec + exact ABI calldata for `bundle`.
pub(super) fn default_guard_spec_and_calldata(
    sender: Address,
    timestamp: u64,
    guard_hash: B256,
) -> (PostConditionGuardSpec, Vec<u8>) {
    let pc_bundle = PostConditionBundle {
        deadline: U256::from(timestamp.saturating_add(60)),
        codeChecks: vec![CodehashCheck {
            target: GUARD_ADDR,
            expectedHash: guard_hash,
        }],
        balanceFloors: vec![BalanceFloorCheck {
            token: Address::ZERO,
            account: sender,
            minPostBal: U256::from(1u64),
        }],
        ..PostConditionBundle::default()
    };
    let spec = build_post_condition_guard_spec(GUARD_ADDR, &pc_bundle);
    let cd = assertPostConditionsCall { bundle: pc_bundle }.abi_encode();
    (spec, cd)
}

fn simulate_sealed_in_revm(
    sealed: &SealedBundle,
    hdr: SnapshotHeader,
    mandate: RiskMandate,
    guard_code: &[u8],
    mc3_code: &[u8],
    seeded_erc20: Option<(Address, Address, U256)>,
) -> Result<(SimulationCertificate, B256), String> {
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(
        sealed.bundle.sender,
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    snap.insert_empty_account(COINBASE);
    if sealed.bundle.chain == Chain::Base {
        snap.insert_empty_account(BASE_FEE_VAULT);
        snap.insert_empty_account(BASE_L1_FEE_VAULT);
        snap.insert_empty_account(BASE_OPERATOR_FEE_VAULT);
    }
    snap.insert_contract(ACTION_ADDR, &ACTION_BYTECODE, U256::ZERO, 1);
    snap.insert_contract(GUARD_ADDR, guard_code, U256::ZERO, 1);
    snap.insert_contract(sealed.bundle.executor, mc3_code, U256::ZERO, 1);
    if let Some((tok_addr, holder, bal)) = seeded_erc20 {
        let erc20_code = hex::decode(MOCK_ERC20_HEX).map_err(|e| format!("{e:?}"))?;
        snap.insert_contract(tok_addr, &erc20_code, U256::ZERO, 1);
        snap.insert_storage(tok_addr, mapping_slot_address(holder, 0), bal);
    }

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let base_l1_fee_config = if sealed.bundle.chain == Chain::Base {
        BaseL1FeeConfig::realistic_offline_post_jovian(hdr.block_number)
    } else {
        BaseL1FeeConfig::LoadFromPredeploy
    };
    let sim_req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x42)),
        header: hdr,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao: hdr.prevrandao.unwrap_or(B256::ZERO),
        base_l1_fee_config,
        mandate,
        base_currency: AssetId::native(sealed.bundle.chain),
        expected_execution_id: Some(sealed.execution_id),
        postcondition_enforcement: PostConditionEnforcement::MandatoryForStateChanging,
        registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
        registry: Some(test_registry()?),
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: BTreeSet::new(),
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices: BTreeMap::new(),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 128,
    };
    let sim_out = sim
        .simulate_bundle(&sealed.bundle, &sim_req)
        .map_err(|e| format!("REVM simulate_bundle failed: {e:?}"))?;
    if !sim_out.report.success {
        return Err(format!(
            "REVM execution reverted: {:?}, alerts={:?}",
            sim_out.report.revert_reason, sim_out.report.risk_alerts
        ));
    }
    let certificate = sim_out.report.certificate.ok_or_else(|| {
        format!(
            "REVM did not issue SimulationCertificate; alerts={:?}",
            sim_out.report.risk_alerts
        )
    })?;
    // Independently compute expected approval digest OUTSIDE `certificate.approval_digest` (B2)!
    let expected_approval_digest = SimulationCertificate::compute_authenticated_digest_parts(
        sealed.execution_id.0,
        &sealed.bundle.block_ref,
        sealed.bundle.mandate_hash,
        sealed.bundle.expires_at_unix_secs,
        certificate.simulation_outcome_digest,
    );
    Ok((certificate, expected_approval_digest))
}

/// Lowers `bundle` via `hpm_lowering::lower_bundle` with real `HpmPostConditionGuard` calldata,
/// executes the exact sealed bytes inside local REVM 42 (`hpm_sim::Simulator`), verifies a real
/// `SimulationCertificate` is issued, and computes `expected_approval_digest` independently.
pub(super) fn lower_and_simulate_bundle_in_revm(
    bundle: &mut AtomicBundle,
    custom_guard: Option<(PostConditionGuardSpec, Vec<u8>)>,
    seeded_erc20: Option<(Address, Address, U256)>,
) -> Result<RealSimulatedBundle, String> {
    let mandate = default_mandate()?;
    let hdr = snapshot_header_for(bundle.chain);
    let expires_at_unix_secs = hdr.timestamp.saturating_add(600);
    let guard_code = hex::decode(HPM_POST_CONDITION_GUARD_HEX).map_err(|e| format!("{e:?}"))?;
    let guard_hash = runtime_codehash(&guard_code);
    let (guard_spec, guard_cd) = custom_guard.unwrap_or_else(|| {
        default_guard_spec_and_calldata(bundle.sender, hdr.timestamp, guard_hash)
    });

    let mc3_code = build_mc3_forwarding_bytecode(ACTION_ADDR, GUARD_ADDR, &guard_cd)?;
    let mut pins = BTreeMap::new();
    pins.insert(ACTION_ADDR, runtime_codehash(&ACTION_BYTECODE));
    pins.insert(GUARD_ADDR, guard_hash);
    pins.insert(bundle.executor, runtime_codehash(&mc3_code));
    if let Some((tok_addr, _, _)) = seeded_erc20 {
        let erc20_code = hex::decode(MOCK_ERC20_HEX).map_err(|e| format!("{e:?}"))?;
        pins.insert(tok_addr, runtime_codehash(&erc20_code));
    }

    let action_call = LoweringCall {
        target: ACTION_ADDR,
        selector: Some([0x12, 0x34, 0x56, 0x78]),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: Vec::new(),
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    };
    let req = LoweringRequest {
        bundle_id: bundle.bundle_id,
        program_id: ProgramId(B256::repeat_byte(0x21)),
        wave: bundle.wave,
        required_boundaries: bundle.required_boundaries.clone(),
        chain: bundle.chain,
        target: ExecutionTarget::Multicall3,
        sender: bundle.sender,
        executor: bundle.executor,
        target_address: bundle.executor,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 500_000,
        block_ref: hdr.to_block_ref(),
        verified_codehashes: pins,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins: Vec::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: vec![action_call],
        post_condition_guard: Some(guard_spec),
        makina: None,
    };
    let sealed = lower_bundle(&req, &LoweringPolicy::default())
        .map_err(|e| format!("lower_bundle failed: {e:?}"))?;
    attach_sealed_to_atomic_bundle(bundle, &sealed);
    let (certificate, expected_approval_digest) =
        simulate_sealed_in_revm(&sealed, hdr, mandate, &guard_code, &mc3_code, seeded_erc20)?;
    Ok(RealSimulatedBundle {
        sealed,
        certificate,
        expected_approval_digest,
        valid_now_secs: hdr.timestamp.saturating_add(10),
        expires_at_unix_secs,
    })
}

/// Lowers and REVM-simulates every planned `AtomicBundle` in `response`, attaching real sealed
/// digests and recording passing `BundleSimulationRef`s.
pub(super) fn lower_and_simulate_all_plan_bundles(
    response: &mut hpm_domain::PlanResponse,
) -> Result<Vec<RealSimulatedBundle>, String> {
    let mut sims = Vec::with_capacity(response.dag.atomic_bundles.len());
    for bundle in &mut response.dag.atomic_bundles {
        let sim = lower_and_simulate_bundle_in_revm(bundle, None, None)?;
        response.simulations.push(hpm_domain::BundleSimulationRef {
            bundle_id: bundle.bundle_id,
            execution_id: sim.sealed.execution_id.0,
            passed: true,
        });
        sims.push(sim);
    }
    Ok(sims)
}

/// Clones `bundle` and flips 1 bit in its first sealed transaction calldata (`FC-01`/`B2`).
pub(super) fn clone_with_flipped_tx_byte(
    bundle: &hpm_execution_ir::LoweredBundle,
) -> hpm_execution_ir::LoweredBundle {
    let mut tampered = bundle.clone();
    if let Some(tx) = tampered.transactions.first_mut() {
        let mut raw = tx.data.to_vec();
        if let Some(last) = raw.last_mut() {
            *last ^= 0x01;
        }
        tx.data = bytes::Bytes::from(raw);
    }
    tampered
}

/// Builds `VerifiedBundleAttestation` slices referencing `sims`.
pub(super) fn attestations_for(
    sims: &[RealSimulatedBundle],
) -> Vec<hpm_flow::VerifiedBundleAttestation<'_>> {
    sims.iter()
        .map(|s| hpm_flow::VerifiedBundleAttestation {
            lowered_bundle: &s.sealed.bundle,
            expected_approval_digest: s.expected_approval_digest,
            certificate: &s.certificate,
        })
        .collect()
}
