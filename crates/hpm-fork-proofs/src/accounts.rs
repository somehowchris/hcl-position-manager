//! The anvil dev-account policy of every fork proof (ADR-003, design §11.3).
//!
//! Anvil's ten dev accounts carry EIP-7702 delegations on a Base mainnet fork (dev #0 has code
//! `0xef0100…`), and base-anvil's default activation admin is dev #5, so none of them may play a
//! part in a proof. Dev account #0 is the one exception: it funds fresh keys by signed transfers.
//! [`admit_account`] is the rule. The harness applies it to the signer and callee of every
//! transaction it sends; code that creates parties the harness never sees (funding legs, the
//! scenario driver) applies it to each holder, owner, submitter, trader and recipient it creates.

use std::fmt;

use alloy_primitives::{Address, address};

use crate::error::ForkProofError;

/// Anvil's ten default dev accounts (mnemonic `test test … junk`, indices 0 to 9).
///
/// On Base mainnet dev accounts carry EIP-7702 delegations (dev #0 has code `0xef0100…`), and
/// base-anvil's default activation admin is dev #5, so none of them is a proof party; dev #0 only
/// funds fresh keys (ADR-003, design §11.3).
pub const ANVIL_DEV_ACCOUNTS: [Address; 10] = [
    address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"),
    address!("0x70997970C51812dc3A010C7d01b50e0d17dc79C8"),
    address!("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"),
    address!("0x90F79bf6EB2c4f870365E785982E1f101E93b906"),
    address!("0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"),
    address!("0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc"),
    address!("0x976EA74026E726554dB657fA54763abd0C3a0aa9"),
    address!("0x14dC79964da2C08b23698B3D3cc7Ca32193d9955"),
    address!("0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f"),
    address!("0xa0Ee7A142d267C1f36714E4a8F75612F20a79720"),
];

/// Private key of anvil dev account #0, the one permitted funding source (public test-only
/// genesis scalar documented by Foundry).
pub(crate) const ANVIL_GENESIS_ACCOUNT0_KEY_HEX: &str =
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// The part an account plays in a fork proof (design §11.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of proof roles that ADR-003's account rule ranges over"
)]
pub enum ProofRole {
    /// Sends the native funding transfer to a fresh key.
    Funder,
    /// Holds the positions a strategy manages.
    Holder,
    /// Owns a Safe holder.
    Owner,
    /// Signs and submits transactions.
    Submitter,
    /// Trades against pools to move prices and accrue fees.
    Trader,
    /// Receives a transfer leg, or is the account a transaction calls.
    Recipient,
    /// Deploys fixtures and the guard.
    Deployer,
}

impl ProofRole {
    const fn name(self) -> &'static str {
        match self {
            Self::Funder => "funder",
            Self::Holder => "holder",
            Self::Owner => "owner",
            Self::Submitter => "submitter",
            Self::Trader => "trader",
            Self::Recipient => "recipient",
            Self::Deployer => "deployer",
        }
    }
}

impl fmt::Display for ProofRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why [`admit_account`] refused an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of ADR-003 account refusals"
)]
pub enum AccountRefusal {
    /// The account is anvil dev account `index`, which never plays this role.
    DevAccount {
        /// Index of the account in [`ANVIL_DEV_ACCOUNTS`].
        index: u8,
    },
    /// Only anvil dev account #0 funds fresh keys.
    NotGenesisFunder,
}

impl fmt::Display for AccountRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DevAccount { index } => write!(
                f,
                "anvil dev account #{index} is never a proof party (EIP-7702-delegated on Base; #5 is base-anvil's activation admin)"
            ),
            Self::NotGenesisFunder => {
                f.write_str("only anvil dev account #0 funds fresh keys (ADR-003)")
            }
        }
    }
}

/// Sentinel value in [`DEV_ACCOUNT_BY_FIRST_BYTE`] when no dev account starts with that byte.
const NO_DEV_ACCOUNT: u8 = u8::MAX;

/// Leading byte of an Ethereum address.
const fn first_byte(addr: Address) -> u8 {
    let [first, ..] = addr.0.0;
    first
}

/// Unique index in [`ANVIL_DEV_ACCOUNTS`] for `byte`, or [`NO_DEV_ACCOUNT`] when absent.
const fn dev_index_for_first_byte(byte: u8) -> u8 {
    let [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9] = ANVIL_DEV_ACCOUNTS;
    if byte == first_byte(a0) {
        0
    } else if byte == first_byte(a1) {
        1
    } else if byte == first_byte(a2) {
        2
    } else if byte == first_byte(a3) {
        3
    } else if byte == first_byte(a4) {
        4
    } else if byte == first_byte(a5) {
        5
    } else if byte == first_byte(a6) {
        6
    } else if byte == first_byte(a7) {
        7
    } else if byte == first_byte(a8) {
        8
    } else if byte == first_byte(a9) {
        9
    } else {
        NO_DEV_ACCOUNT
    }
}

/// Builds the 256-entry first-byte dispatch table for [`ANVIL_DEV_ACCOUNTS`] at compile time.
const fn build_first_byte_table() -> [u8; 256] {
    let mut table = [NO_DEV_ACCOUNT; 256];
    let mut slice = table.as_mut_slice();
    let mut byte = 0_u8;
    while let Some((slot, rest)) = slice.split_first_mut() {
        *slot = dev_index_for_first_byte(byte);
        byte = byte.wrapping_add(1);
        slice = rest;
    }
    table
}

/// Direct first-byte index into [`ANVIL_DEV_ACCOUNTS`] (`NO_DEV_ACCOUNT` on miss).
///
/// All ten [`ANVIL_DEV_ACCOUNTS`] have pairwise-distinct leading bytes, enforced below at compile
/// time, so 246 of 256 leading byte values reject in a single byte load and the remaining 10
/// require at most one 20-byte address comparison.
const DEV_ACCOUNT_BY_FIRST_BYTE: [u8; 256] = build_first_byte_table();

/// Compile-time proof that every [`ANVIL_DEV_ACCOUNTS`] entry maps uniquely via its first byte.
const _: () = {
    let [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9] = ANVIL_DEV_ACCOUNTS;
    assert!(
        dev_index_for_first_byte(first_byte(a0)) == 0
            && dev_index_for_first_byte(first_byte(a1)) == 1
            && dev_index_for_first_byte(first_byte(a2)) == 2
            && dev_index_for_first_byte(first_byte(a3)) == 3
            && dev_index_for_first_byte(first_byte(a4)) == 4
            && dev_index_for_first_byte(first_byte(a5)) == 5
            && dev_index_for_first_byte(first_byte(a6)) == 6
            && dev_index_for_first_byte(first_byte(a7)) == 7
            && dev_index_for_first_byte(first_byte(a8)) == 8
            && dev_index_for_first_byte(first_byte(a9)) == 9,
        "all ten ANVIL_DEV_ACCOUNTS must have pairwise-distinct leading bytes"
    );
};

/// The index of `address` in [`ANVIL_DEV_ACCOUNTS`], if it is a dev account.
#[inline]
fn dev_account_index(address: Address) -> Option<u8> {
    let idx = DEV_ACCOUNT_BY_FIRST_BYTE
        .get(usize::from(first_byte(address)))
        .copied()
        .unwrap_or(NO_DEV_ACCOUNT);
    let dev = ANVIL_DEV_ACCOUNTS.get(usize::from(idx))?;
    (*dev == address).then_some(idx)
}

/// Out-of-line refusal constructor so the admitted fast path of [`admit_account`] stays compact
/// and avoids spilling the large [`ForkProofError`] variant on stack.
#[cold]
#[inline(never)]
const fn refuse_account(
    address: Address,
    role: ProofRole,
    reason: AccountRefusal,
) -> Result<(), ForkProofError> {
    Err(ForkProofError::AccountRefused {
        address,
        role,
        reason,
    })
}

/// Out-of-line refusal for a non-genesis [`ProofRole::Funder`] address.
#[cold]
#[inline(never)]
fn refuse_non_genesis_funder(address: Address) -> Result<(), ForkProofError> {
    let reason = dev_account_index(address).map_or(AccountRefusal::NotGenesisFunder, |index| {
        AccountRefusal::DevAccount { index }
    });
    Err(ForkProofError::AccountRefused {
        address,
        role: ProofRole::Funder,
        reason,
    })
}

/// Admits `address` to `role` under ADR-003: anvil dev account #0 only ever funds, every other
/// dev account is refused in every role, and any other account may play any role but funder.
///
/// The harness applies it to every signer and call target it submits for, so no dev account
/// signs, deploys or is called in a proof except dev #0 funding a fresh key. Parties created
/// outside the harness ([`crate::funding::FreshKey`], the scenario driver) pass it too.
///
/// # Errors
///
/// Returns [`ForkProofError::AccountRefused`] when the rule refuses the pair.
#[inline(always)]
#[expect(
    clippy::inline_always,
    reason = "hot ADR-003 guard on every signer/callee; inlining avoids copying large Result<(), ForkProofError> on the admitted fast path"
)]
pub fn admit_account(address: Address, role: ProofRole) -> Result<(), ForkProofError> {
    if matches!(role, ProofRole::Funder) {
        let [dev0, ..] = ANVIL_DEV_ACCOUNTS;
        if address == dev0 {
            return Ok(());
        }
        return refuse_non_genesis_funder(address);
    }
    if let Some(index) = dev_account_index(address) {
        return refuse_account(address, role, AccountRefusal::DevAccount { index });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hpm_exec::{ExecutionSigner, LocalPrivateKeySigner};

    use super::*;

    /// Every role ADR-003's account rule ranges over.
    const ROLES: [ProofRole; 7] = [
        ProofRole::Funder,
        ProofRole::Holder,
        ProofRole::Owner,
        ProofRole::Submitter,
        ProofRole::Trader,
        ProofRole::Recipient,
        ProofRole::Deployer,
    ];

    #[test]
    fn dev_accounts_table_starts_with_the_genesis_funder_key() {
        let mut key = String::from(ANVIL_GENESIS_ACCOUNT0_KEY_HEX);
        let signer = ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_hex_zeroizing(&mut key).unwrap(),
        );
        assert_eq!(ANVIL_DEV_ACCOUNTS.first(), Some(&signer.address()));
        assert_eq!(dev_account_index(signer.address()), Some(0));
    }

    #[test]
    fn dev_accounts_zero_only_ever_funds() {
        let zero = ANVIL_DEV_ACCOUNTS.first().copied().unwrap();
        for role in ROLES {
            let admitted = admit_account(zero, role);
            if role == ProofRole::Funder {
                assert!(admitted.is_ok(), "dev #0 funds");
            } else {
                assert!(
                    matches!(
                        admitted,
                        Err(ForkProofError::AccountRefused {
                            reason: AccountRefusal::DevAccount { index: 0 },
                            ..
                        })
                    ),
                    "dev #0 refused as {role}"
                );
            }
        }
    }

    #[test]
    fn dev_accounts_zero_is_refused_as_holder_owner_trader_and_recipient() {
        let zero = ANVIL_DEV_ACCOUNTS.first().copied().unwrap();
        for role in [
            ProofRole::Holder,
            ProofRole::Owner,
            ProofRole::Trader,
            ProofRole::Recipient,
        ] {
            let err = admit_account(zero, role).unwrap_err();
            assert!(
                matches!(
                    err,
                    ForkProofError::AccountRefused {
                        address,
                        role: refused,
                        reason: AccountRefusal::DevAccount { index: 0 },
                    } if address == zero && refused == role
                ),
                "dev #0 refused as {role}: {err}"
            );
        }
    }

    #[test]
    fn dev_accounts_others_are_refused_in_every_role() {
        for (index, dev) in ANVIL_DEV_ACCOUNTS.iter().enumerate().skip(1) {
            let index = u8::try_from(index).unwrap();
            for role in ROLES {
                let err = admit_account(*dev, role).unwrap_err();
                assert!(
                    matches!(
                        err,
                        ForkProofError::AccountRefused {
                            address,
                            role: refused_role,
                            reason: AccountRefusal::DevAccount { index: refused },
                        } if address == *dev && refused_role == role && refused == index
                    ),
                    "dev #{index} refused as {role}: {err}"
                );
            }
        }
    }

    #[test]
    fn dev_accounts_activation_admin_is_dev_five() {
        let activation_admin = address!("0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc");
        assert_eq!(dev_account_index(activation_admin), Some(5));
        assert!(admit_account(activation_admin, ProofRole::Submitter).is_err());
    }

    #[test]
    fn dev_accounts_fresh_keys_play_every_role_but_funder() {
        let fresh =
            ExecutionSigner::LocalPrivateKey(LocalPrivateKeySigner::random_ephemeral().unwrap())
                .address();
        assert_eq!(dev_account_index(fresh), None);
        for role in ROLES {
            let admitted = admit_account(fresh, role);
            if role == ProofRole::Funder {
                assert!(
                    matches!(
                        admitted,
                        Err(ForkProofError::AccountRefused {
                            reason: AccountRefusal::NotGenesisFunder,
                            ..
                        })
                    ),
                    "only dev #0 funds"
                );
            } else {
                assert!(admitted.is_ok(), "fresh key admitted as {role}");
            }
        }
    }

    #[test]
    fn dev_accounts_roles_are_listed_once() {
        let mut roles = ROLES.to_vec();
        roles.sort_unstable();
        roles.dedup();
        assert_eq!(roles.len(), ROLES.len(), "ROLES has no duplicates");
    }

    #[test]
    fn dev_accounts_first_byte_table_matches_linear_scan_including_collisions() {
        let mut expected_hits = 0_usize;
        for byte in 0_u8..=u8::MAX {
            let mut raw = [0x11_u8; 20];
            if let Some(first) = raw.first_mut() {
                *first = byte;
            }
            let synthetic = Address::from(raw);
            let linear = ANVIL_DEV_ACCOUNTS
                .iter()
                .position(|dev| *dev == synthetic)
                .and_then(|i| u8::try_from(i).ok());
            assert_eq!(dev_account_index(synthetic), linear);
            if DEV_ACCOUNT_BY_FIRST_BYTE
                .get(usize::from(byte))
                .copied()
                .unwrap_or(NO_DEV_ACCOUNT)
                != NO_DEV_ACCOUNT
            {
                expected_hits += 1;
            }
        }
        assert_eq!(expected_hits, ANVIL_DEV_ACCOUNTS.len());

        // Flip every byte position of every dev account to verify full 20-byte equality check.
        for (idx, dev) in ANVIL_DEV_ACCOUNTS.iter().enumerate() {
            assert_eq!(dev_account_index(*dev), u8::try_from(idx).ok());
            for pos in 0..20 {
                let mut mutated = dev.0.0;
                if let Some(slot) = mutated.get_mut(pos) {
                    *slot ^= 0x01;
                }
                let addr = Address::from(mutated);
                assert_eq!(dev_account_index(addr), None);
                for role in ROLES {
                    let admitted = admit_account(addr, role);
                    if role == ProofRole::Funder {
                        assert!(matches!(
                            admitted,
                            Err(ForkProofError::AccountRefused {
                                reason: AccountRefusal::NotGenesisFunder,
                                ..
                            })
                        ));
                    } else {
                        assert!(admitted.is_ok());
                    }
                }
            }
        }
    }
}
