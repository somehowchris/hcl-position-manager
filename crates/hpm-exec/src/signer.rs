//! Isolated key-custody signer wrappers (`ExecutionSigner`) and exact EIP-1559 RLP signing /
//! recovery helpers (`OFFCHAIN_EVM_DEVSECOPS §1`, `FC-01`).
//!
//! `hpm-exec` is the SOLE production crate permitted to import `alloy-signer-local`.
//! Every in-memory secret buffer is wrapped in `ZeroizeOnDrop` with redacted `Debug` output that
//! NEVER prints key bytes or lengths.

use std::borrow::Cow;
use std::fmt;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use alloy_consensus::{SignableTransaction, Signed, TxEip1559};
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, Signature, TxKind, U256, keccak256};
use alloy_signer::SignerSync;
use alloy_signer::k256::elliptic_curve::rand_core::OsRng;
use alloy_signer_local::PrivateKeySigner;
use bytes::Bytes;
use hpm_domain::{Chain, ExecutionId};
use hpm_execution_ir::SealedTxEnvelope;
use hpm_execution_ir::model::{Envelope, EoaTx, FeeCeiling, SealedExecutable};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{ApprovalMismatchReason, CeilingBreach, EnvelopeField, ExecError};

/// Zeroizing 32-byte private key container with strictly redacted `Debug` & `Display`.
///
/// Deliberately omits `Clone`, `Copy`, `Default`, `Serialize`, and `Deserialize` to prevent
/// accidental duplication or serialization of secret key material.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKeyMaterial {
    bytes: [u8; 32],
}

impl SecretKeyMaterial {
    /// Moves key bytes out of `raw` into a zeroizing container and immediately scrubs `raw`.
    #[must_use]
    pub fn take_and_zeroize(raw: &mut [u8; 32]) -> Self {
        let copy = *raw;
        raw.zeroize();
        Self { bytes: copy }
    }

    /// Borrows the underlying 32-byte scalar strictly inside this custody module.
    const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl fmt::Debug for SecretKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

impl fmt::Display for SecretKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

/// Zeroizing keystore passphrase container with strictly redacted `Debug` & `Display`.
///
/// Deliberately omits `Clone`, `Copy`, `Default`, `Serialize`, and `Deserialize`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretPassphrase {
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretPassphrase {
    /// Takes ownership of passphrase bytes and wraps them in a zeroizing buffer.
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Takes ownership of a UTF-8 passphrase string and wraps its bytes in a zeroizing buffer.
    #[must_use]
    pub fn from_string(passphrase: String) -> Self {
        Self::from_vec(passphrase.into_bytes())
    }

    /// Borrows the raw passphrase bytes strictly for keystore decryption.
    fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl fmt::Debug for SecretPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

impl fmt::Display for SecretPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

/// Source for decrypting a Web3 V3 / EIP-2335 encrypted keystore file on demand.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed keystore passphrase source ontology; CLI argv flags permanently prohibited"
)]
pub enum KeystorePassphraseSource {
    /// Zeroizing in-memory passphrase read from TTY or secure IPC (never CLI argv).
    InMemory(SecretPassphrase),
    /// Mounted secret file path (e.g., Kubernetes `0400` tmpfs secret), read on demand and
    /// immediately scrubbed from memory after decryption.
    SecretFile(PathBuf),
}

impl fmt::Debug for KeystorePassphraseSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InMemory(_) => f.write_str("KeystorePassphraseSource::InMemory(<REDACTED>)"),
            Self::SecretFile(path) => f
                .debug_tuple("KeystorePassphraseSource::SecretFile")
                .field(path)
                .finish(),
        }
    }
}

/// In-memory local EOA private-key signer wrapping raw scalar bytes in [`SecretKeyMaterial`]
/// (`ZeroizeOnDrop`) with redacted `Debug`.
pub struct LocalPrivateKeySigner {
    address: Address,
    key: SecretKeyMaterial,
}

impl fmt::Debug for LocalPrivateKeySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalPrivateKeySigner")
            .field("address", &self.address)
            .field("key", &"<REDACTED>")
            .finish()
    }
}

impl LocalPrivateKeySigner {
    /// Constructs a [`LocalPrivateKeySigner`] from raw 32-byte key material, immediately
    /// zeroizing `raw_key` in place.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::SignerError`] if `raw_key` is not a valid secp256k1 scalar (e.g., all
    /// zeroes or `>= n`).
    pub fn from_zeroized_bytes(raw_key: &mut [u8; 32]) -> Result<Self, ExecError> {
        let key = SecretKeyMaterial::take_and_zeroize(raw_key);
        let address = derive_address_from_material(&key)?;
        Ok(Self { address, key })
    }

    /// Parses a 32-byte hex key (with optional `0x` prefix), zeroizing `hex_secret` in place
    /// before returning (even on error).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::SignerError`] if hex decoding fails or the scalar is invalid.
    pub fn from_hex_zeroizing(hex_secret: &mut String) -> Result<Self, ExecError> {
        let trimmed = hex_secret.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let mut decoded = Zeroizing::new([0u8; 32]);
        let decode_res = hex::decode_to_slice(stripped, decoded.as_mut());
        hex_secret.zeroize();
        decode_res.map_err(|_| {
            ExecError::SignerError(Cow::Borrowed("invalid 32-byte hex key encoding"))
        })?;
        let mut raw = *decoded;
        decoded.zeroize();
        Self::from_zeroized_bytes(&mut raw)
    }

    /// Generates an ephemeral random local EOA signer suitable for local fork proofs and tests.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::SignerError`] if key material extraction fails unexpectedly.
    pub fn random_ephemeral() -> Result<Self, ExecError> {
        let generated = PrivateKeySigner::random();
        let mut raw = generated.to_bytes().0;
        drop(generated);
        Self::from_zeroized_bytes(&mut raw)
    }

    /// Returns the EOA address derived from this private key.
    #[must_use]
    pub const fn address(&self) -> Address {
        self.address
    }

    /// Signs a 32-byte prehash digest using an ephemeral `PrivateKeySigner` dropped immediately
    /// after producing the ECDSA signature.
    fn sign_prehash(&self, digest: &B256) -> Result<Signature, ExecError> {
        let ephemeral = ephemeral_signer_from_material(&self.key)?;
        let sig = ephemeral
            .sign_hash_sync(digest)
            .map_err(|_| ExecError::SignerError(Cow::Borrowed("ECDSA prehash signing failed")))?;
        drop(ephemeral);
        verify_recovered_address(&sig, digest, self.address)?;
        Ok(sig)
    }

    /// Signs owned [`TxEip1559`] transactions using a single stack-scoped ephemeral
    /// `PrivateKeySigner` dropped immediately before returning.
    fn sign_eoa_txs_batch(&self, txs: Vec<TxEip1559>) -> Result<Vec<SignedEip1559Tx>, ExecError> {
        if txs.is_empty() {
            return Ok(Vec::new());
        }
        let ephemeral = ephemeral_signer_from_material(&self.key)?;
        let result = sign_eoa_txs_with_ephemeral(&ephemeral, self.address, txs);
        drop(ephemeral);
        result
    }

    /// Signs all sealed bundle transactions using a single stack-scoped ephemeral
    /// `PrivateKeySigner` dropped immediately before returning.
    fn sign_bundle_envelopes(
        &self,
        chain: Chain,
        txs: &[SealedTxEnvelope],
        fees: Eip1559FeeParams,
    ) -> Result<Vec<SignedEip1559Tx>, ExecError> {
        validate_fee_params(fees)?;
        if txs.is_empty() {
            return Ok(Vec::new());
        }
        let ephemeral = ephemeral_signer_from_material(&self.key)?;
        let result = sign_sealed_txs_with_ephemeral(&ephemeral, self.address, chain, txs, fees);
        drop(ephemeral);
        result
    }
}

/// On-demand encrypted Web3 V3 / EIP-2335 JSON keystore signer.
///
/// Plaintext private key material is NEVER cached across signing calls: each signing operation
/// decrypts the keystore file, signs the single prehash digest, verifies the recovered EOA
/// address, and immediately drops and zeroizes both the ephemeral key and passphrase buffer.
pub struct KeystoreSigner {
    keystore_path: PathBuf,
    expected_address: Address,
    passphrase_source: KeystorePassphraseSource,
}

impl fmt::Debug for KeystoreSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeystoreSigner")
            .field("keystore_path", &self.keystore_path)
            .field("expected_address", &self.expected_address)
            .field("passphrase_source", &self.passphrase_source)
            .finish()
    }
}

impl KeystoreSigner {
    /// Creates an on-demand [`KeystoreSigner`] pinned to `keystore_path` and `expected_address`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::KeystoreError`] if `expected_address` is zero or `keystore_path` does
    /// not exist.
    pub fn new(
        keystore_path: PathBuf,
        expected_address: Address,
        passphrase_source: KeystorePassphraseSource,
    ) -> Result<Self, ExecError> {
        if expected_address.is_zero() {
            return Err(ExecError::KeystoreError(Cow::Borrowed(
                "expected keystore address must be non-zero",
            )));
        }
        if !keystore_path.exists() {
            return Err(ExecError::KeystoreError(Cow::Owned(format!(
                "keystore file not found at {}",
                keystore_path.display()
            ))));
        }
        Ok(Self {
            keystore_path,
            expected_address,
            passphrase_source,
        })
    }

    /// Returns the expected EOA address of this encrypted keystore.
    #[must_use]
    pub const fn address(&self) -> Address {
        self.expected_address
    }

    /// Borrows the encrypted keystore path on disk.
    #[must_use]
    pub fn keystore_path(&self) -> &Path {
        &self.keystore_path
    }

    /// Decrypts the encrypted Web3 V3 keystore ONCE into a stack-scoped `Zeroizing<[u8; 32]>`
    /// guard, verifying the derived EOA address matches `self.expected_address` and immediately
    /// dropping the temporary signer and passphrase buffer.
    fn decrypt_to_zeroizing_key(&self) -> Result<Zeroizing<[u8; 32]>, ExecError> {
        let ephemeral = match &self.passphrase_source {
            KeystorePassphraseSource::InMemory(secret) => {
                PrivateKeySigner::decrypt_keystore(&self.keystore_path, secret.as_slice()).map_err(
                    |_| {
                        ExecError::KeystoreError(Cow::Borrowed(
                            "failed decrypting Web3 keystore with provided passphrase",
                        ))
                    },
                )?
            }
            KeystorePassphraseSource::SecretFile(pass_path) => {
                let raw_bytes = fs::read(pass_path).map_err(|_| {
                    ExecError::KeystoreError(Cow::Borrowed(
                        "failed reading mounted keystore passphrase secret file",
                    ))
                })?;
                let mut zeroizing_buf = Zeroizing::new(raw_bytes);
                while matches!(zeroizing_buf.last(), Some(b'\n' | b'\r')) {
                    let _ = zeroizing_buf.pop();
                }
                let signer_res = PrivateKeySigner::decrypt_keystore(
                    &self.keystore_path,
                    zeroizing_buf.as_slice(),
                );
                zeroizing_buf.zeroize();
                signer_res.map_err(|_| {
                    ExecError::KeystoreError(Cow::Borrowed(
                        "failed decrypting Web3 keystore from secret file passphrase",
                    ))
                })?
            }
        };

        let derived = ephemeral.address();
        if derived != self.expected_address {
            drop(ephemeral);
            return Err(ExecError::SenderMismatch {
                expected: self.expected_address,
                signer: derived,
            });
        }
        let key_guard = Zeroizing::new(ephemeral.to_bytes().0);
        drop(ephemeral);
        Ok(key_guard)
    }

    /// Decrypts the keystore strictly on demand, signs `digest`, verifies recovered address, and
    /// immediately drops & zeroizes the ephemeral key and passphrase.
    fn sign_prehash(&self, digest: &B256) -> Result<Signature, ExecError> {
        let key_guard = self.decrypt_to_zeroizing_key()?;
        let ephemeral = ephemeral_signer_from_slice(&key_guard)?;
        let sig = ephemeral
            .sign_hash_sync(digest)
            .map_err(|_| ExecError::SignerError(Cow::Borrowed("keystore ECDSA signing failed")))?;
        drop(ephemeral);
        drop(key_guard);
        verify_recovered_address(&sig, digest, self.expected_address)?;
        Ok(sig)
    }

    /// Decrypts the Web3 V3 keystore ONCE into a stack-scoped `Zeroizing<[u8; 32]>` guard, signs
    /// every sealed bundle transaction in `txs` in-memory with recovered-address verification, and
    /// immediately zeroizes and drops the decrypted key material before returning (never cached
    /// across calls).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if fee parameters are invalid, keystore decryption fails, derived
    /// address disagrees with `self.address()`, or ECDSA signing/recovery fails.
    pub fn sign_bundle_envelopes(
        &self,
        chain: Chain,
        txs: &[SealedTxEnvelope],
        fees: Eip1559FeeParams,
    ) -> Result<Vec<SignedEip1559Tx>, ExecError> {
        validate_fee_params(fees)?;
        if txs.is_empty() {
            return Ok(Vec::new());
        }
        let key_guard = self.decrypt_to_zeroizing_key()?;
        let ephemeral = ephemeral_signer_from_slice(&key_guard)?;
        let result =
            sign_sealed_txs_with_ephemeral(&ephemeral, self.expected_address, chain, txs, fees);
        drop(ephemeral);
        drop(key_guard);
        result
    }

    /// Decrypts the Web3 V3 keystore ONCE into a stack-scoped `Zeroizing<[u8; 32]>` guard, signs
    /// every [`TxEip1559`] in `txs` in-memory, and immediately zeroizes and drops the decrypted
    /// key material before returning (never cached across calls).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if fee parameters are invalid, keystore decryption fails, derived
    /// address disagrees with `self.address()`, or ECDSA signing/recovery fails.
    pub fn sign_eoa_txs_batch(
        &self,
        txs: Vec<TxEip1559>,
    ) -> Result<Vec<SignedEip1559Tx>, ExecError> {
        if txs.is_empty() {
            return Ok(Vec::new());
        }
        let key_guard = self.decrypt_to_zeroizing_key()?;
        let ephemeral = ephemeral_signer_from_slice(&key_guard)?;
        let result = sign_eoa_txs_with_ephemeral(&ephemeral, self.expected_address, txs);
        drop(ephemeral);
        drop(key_guard);
        result
    }
}

/// Out-of-process external signing transport mode (zero private key material inside HPM).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed external wallet signing transport ontology per OFFCHAIN_EVM_DEVSECOPS"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalWalletMode {
    /// Browser / desktop EIP-1193 injected provider.
    Eip1193,
    /// `WalletConnect` v2 relay session.
    WalletConnect,
    /// Air-gapped QR / EIP-4527 offline signing export.
    QrOffline,
    /// Offline Gnosis Safe / Makina governance proposal export.
    SafeProposal,
}

/// Exportable unsigned EIP-1559 transaction envelope for external wallets (EIP-1193 /
/// `WalletConnect` / QR).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedEip1559Envelope {
    /// Canonical owning bundle [`ExecutionId`].
    pub execution_id: ExecutionId,
    /// Zero-based transaction index inside the bundle.
    pub tx_index: u32,
    /// Target chain.
    pub chain: Chain,
    /// Numeric EIP-155 chain ID.
    pub chain_id: u64,
    /// Expected signing EOA address.
    pub sender: Address,
    /// Transaction nonce.
    pub nonce: u64,
    /// Target contract or recipient address.
    pub to: Address,
    /// Native ETH value in wei (exact decimal string for JSON safety).
    pub value_wei: String,
    /// Exact native ETH value in wei.
    pub value: U256,
    /// EIP-1559 `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// EIP-1559 `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
    /// Gas limit.
    pub gas_limit: u64,
    /// Exact ABI-encoded calldata bytes.
    pub input: Bytes,
    /// Exact EIP-1559 signing prehash (`keccak256(0x02 || rlp([chain_id, nonce, ...]))`).
    pub signature_hash: B256,
    /// External wallet export target mode.
    pub wallet_mode: ExternalWalletMode,
}

/// Closed-enum execution signer isolating all private-key custody strictly within `hpm-exec`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed execution signer ontology enforcing strict key-custody isolation"
)]
#[derive(Debug)]
pub enum ExecutionSigner {
    /// Ephemeral / local private key wrapped in `ZeroizeOnDrop` with redacted `Debug`.
    LocalPrivateKey(LocalPrivateKeySigner),
    /// On-demand Web3 V3 / EIP-2335 encrypted keystore decryptor zeroizing password & key per op.
    KeystoreFile(KeystoreSigner),
    /// Zero-custody external wallet exporter (EIP-1193 / `WalletConnect` / QR / Safe proposal).
    UnsignedExternal {
        /// Expected external wallet EOA address.
        sender: Address,
        /// External wallet transport mode.
        mode: ExternalWalletMode,
    },
}

impl ExecutionSigner {
    /// Returns the EOA sender address associated with this signer.
    #[must_use]
    pub const fn address(&self) -> Address {
        match self {
            Self::LocalPrivateKey(local) => local.address(),
            Self::KeystoreFile(ks) => ks.address(),
            Self::UnsignedExternal { sender, .. } => *sender,
        }
    }

    /// Returns `true` iff this signer is an unsigned external wallet exporter.
    #[must_use]
    pub const fn is_external(&self) -> bool {
        matches!(self, Self::UnsignedExternal { .. })
    }

    /// Signs a 32-byte transaction prehash digest, failing closed for [`Self::UnsignedExternal`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::ExternalSigningRequired`] for external wallets, or
    /// [`ExecError::SignerError`] / [`ExecError::KeystoreError`] on signing failure.
    pub fn sign_prehash(&self, digest: &B256) -> Result<Signature, ExecError> {
        match self {
            Self::LocalPrivateKey(local) => local.sign_prehash(digest),
            Self::KeystoreFile(ks) => ks.sign_prehash(digest),
            Self::UnsignedExternal { sender, .. } => {
                Err(ExecError::ExternalSigningRequired { sender: *sender })
            }
        }
    }
}

/// Concrete EIP-1559 fee & gas-limit parameters sealed in a [`hpm_execution_ir::LoweredBundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Eip1559FeeParams {
    /// `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
    /// Transaction gas limit.
    pub gas_limit: u64,
}

/// Signed EIP-1559 transaction paired with its EIP-2718 raw wire bytes and verified sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEip1559Tx {
    /// Canonical Ethereum transaction hash (`keccak256(raw_eip2718)`).
    pub tx_hash: B256,
    /// Verified EOA sender address recovered from the ECDSA signature.
    pub sender: Address,
    /// Concrete unsigned EIP-1559 transaction body.
    pub tx: TxEip1559,
    /// Exact EIP-2718 (`0x02 || rlp(...)`) bytes passed to `eth_sendRawTransaction`.
    pub raw_eip2718: Bytes,
    /// Exact EIP-1559 signing prehash.
    pub signature_hash: B256,
}

/// Constructs an unsigned [`TxEip1559`] directly from a [`SealedTxEnvelope`] and bundle fee caps.
///
/// Uses zero-copy `bytes::Bytes` sharing into `alloy_primitives::Bytes`.
#[must_use]
pub fn build_eip1559_from_sealed(
    chain: Chain,
    sealed: &SealedTxEnvelope,
    fees: Eip1559FeeParams,
) -> TxEip1559 {
    TxEip1559 {
        chain_id: chain.chain_id().0,
        nonce: sealed.nonce,
        gas_limit: fees.gas_limit,
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        to: TxKind::Call(sealed.to),
        value: sealed.value,
        access_list: AccessList::default(),
        input: AlloyBytes::from(Bytes::clone(&sealed.data)),
    }
}

/// Builds an [`UnsignedEip1559Envelope`] ready for external EIP-1193 / `WalletConnect` / QR signing.
#[must_use]
pub fn build_unsigned_eip1559_envelope(
    execution_id: ExecutionId,
    tx_index: u32,
    chain: Chain,
    sender: Address,
    sealed: &SealedTxEnvelope,
    fees: Eip1559FeeParams,
    wallet_mode: ExternalWalletMode,
) -> UnsignedEip1559Envelope {
    let tx = build_eip1559_from_sealed(chain, sealed, fees);
    let signature_hash = tx.signature_hash();
    UnsignedEip1559Envelope {
        execution_id,
        tx_index,
        chain,
        chain_id: chain.chain_id().0,
        sender,
        nonce: sealed.nonce,
        to: sealed.to,
        value_wei: sealed.value.to_string(),
        value: sealed.value,
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        gas_limit: fees.gas_limit,
        input: Bytes::clone(&sealed.data),
        signature_hash,
        wallet_mode,
    }
}

/// Signs an exact [`SealedTxEnvelope`] into canonical EIP-2718 type-2 raw RLP bytes using
/// `signer`, verifying recovered sender identity and byte-identity before returning.
///
/// Designed as the single sanctioned signing entry point for both production execution and Phase 3
/// `hpm-fork-proofs` (zero `vm.prank`, zero `deny.toml` relaxation).
///
/// # Errors
///
/// Returns [`ExecError`] if fee parameters are invalid, signing fails, or sender recovery fails.
pub fn sign_sealed_tx_to_raw_rlp(
    signer: &ExecutionSigner,
    chain: Chain,
    sealed: &SealedTxEnvelope,
    fees: Eip1559FeeParams,
) -> Result<SignedEip1559Tx, ExecError> {
    validate_fee_params(fees)?;
    let tx = build_eip1559_from_sealed(chain, sealed, fees);
    sign_owned_eoa_tx_to_raw_rlp(signer, tx)
}

/// Signs all sealed bundle transactions in `txs` into canonical EIP-2718 type-2 raw RLP bytes in
/// exact input order.
///
/// For [`ExecutionSigner::KeystoreFile`], decrypts the encrypted Web3 V3 keystore **once** into a
/// stack-scoped `Zeroizing<[u8; 32]>` guard, signs all `0..N` envelopes in-memory with per-tx
/// recovered-address verification, and zeroizes immediately on drop before returning.
///
/// # Errors
///
/// Returns [`ExecError::ExternalSigningRequired`] for external wallets, or [`ExecError`] if fee
/// parameters are invalid, keystore decryption fails, or ECDSA signing/recovery fails.
pub fn sign_sealed_bundle_to_raw_rlp(
    signer: &ExecutionSigner,
    chain: Chain,
    txs: &[SealedTxEnvelope],
    fees: Eip1559FeeParams,
) -> Result<Vec<SignedEip1559Tx>, ExecError> {
    match signer {
        ExecutionSigner::LocalPrivateKey(local) => local.sign_bundle_envelopes(chain, txs, fees),
        ExecutionSigner::KeystoreFile(ks) => ks.sign_bundle_envelopes(chain, txs, fees),
        ExecutionSigner::UnsignedExternal { sender, .. } => {
            Err(ExecError::ExternalSigningRequired { sender: *sender })
        }
    }
}

/// Signs any concrete EOA [`TxEip1559`] transaction into canonical EIP-2718 raw RLP bytes using
/// `signer`.
///
/// Used by `hpm-fork-proofs` for setup transfers, WETH wraps, and real EOA settlement transactions
/// strictly through `hpm-exec`.
///
/// # Errors
///
/// Returns [`ExecError`] if signing fails, fee caps are inconsistent, or signature recovery
/// disagrees with `signer.address()`.
pub fn sign_eoa_tx_to_raw_rlp(
    signer: &ExecutionSigner,
    tx: &TxEip1559,
) -> Result<SignedEip1559Tx, ExecError> {
    sign_owned_eoa_tx_to_raw_rlp(signer, tx.clone())
}

/// Signs concrete EOA [`TxEip1559`] transactions into canonical EIP-2718 raw RLP bytes in order.
///
/// For [`ExecutionSigner::KeystoreFile`], decrypts the encrypted keystore at most once into a
/// stack-scoped `Zeroizing<[u8; 32]>` guard and zeroizes immediately on drop.
///
/// # Errors
///
/// Returns [`ExecError::ExternalSigningRequired`] for external wallets, or [`ExecError`] if fee
/// caps are inconsistent, keystore decryption fails, or ECDSA signing/recovery fails.
pub fn sign_eoa_txs_to_raw_rlp(
    signer: &ExecutionSigner,
    txs: Vec<TxEip1559>,
) -> Result<Vec<SignedEip1559Tx>, ExecError> {
    match signer {
        ExecutionSigner::LocalPrivateKey(local) => local.sign_eoa_txs_batch(txs),
        ExecutionSigner::KeystoreFile(ks) => ks.sign_eoa_txs_batch(txs),
        ExecutionSigner::UnsignedExternal { sender, .. } => {
            Err(ExecError::ExternalSigningRequired { sender: *sender })
        }
    }
}

fn sign_owned_eoa_tx_to_raw_rlp(
    signer: &ExecutionSigner,
    tx: TxEip1559,
) -> Result<SignedEip1559Tx, ExecError> {
    validate_fee_params(Eip1559FeeParams {
        max_fee_per_gas: tx.max_fee_per_gas,
        max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
        gas_limit: tx.gas_limit,
    })?;
    let signature_hash = tx.signature_hash();
    // `ExecutionSigner::sign_prehash` already runs `verify_recovered_address` against
    // `signer.address()` on `signature_hash` for both `LocalPrivateKey` and `KeystoreFile`
    // (and fails closed for `UnsignedExternal`).
    let signature = signer.sign_prehash(&signature_hash)?;
    let expected_sender = signer.address();
    assemble_signed_eip1559_prehashed(
        tx,
        signature_hash,
        signature,
        expected_sender,
        RecoveryVerifyMode::AlreadyVerifiedBySigner,
    )
}

/// Verifies an externally produced ECDSA `signature` (e.g., from `WalletConnect` or QR hardware
/// wallet) against `sealed` and `expected_sender`, assembling canonical EIP-2718 raw RLP bytes.
///
/// # Errors
///
/// Returns [`ExecError::SenderMismatch`] or [`ExecError::SignerError`] if the signature does not
/// recover `expected_sender` over the exact `SealedTxEnvelope` prehash.
pub fn assemble_externally_signed_eip1559_tx(
    chain: Chain,
    expected_sender: Address,
    sealed: &SealedTxEnvelope,
    fees: Eip1559FeeParams,
    signature: Signature,
) -> Result<SignedEip1559Tx, ExecError> {
    validate_fee_params(fees)?;
    let tx = build_eip1559_from_sealed(chain, sealed, fees);
    assemble_signed_eip1559(tx, signature, expected_sender)
}

/// Decodes raw EIP-2718 type-2 (`0x02 || rlp(...)`) signed transaction bytes, recovers the EOA
/// signer via pure-Rust `k256`, and returns `(TxEip1559, recovered_sender, tx_hash)`.
///
/// Rejects trailing garbage bytes, non-EIP-1559 types, and invalid signatures fail-closed.
///
/// # Errors
///
/// Returns [`ExecError::RlpDecodeError`] or [`ExecError::SignerError`] on malformed bytes or
/// unrecoverable signatures.
pub fn decode_and_recover_eip1559_raw_rlp(
    raw_eip2718: &[u8],
) -> Result<(TxEip1559, Address, B256), ExecError> {
    if raw_eip2718.is_empty() {
        return Err(ExecError::RlpDecodeError(Cow::Borrowed(
            "empty raw EIP-2718 transaction buffer",
        )));
    }
    let mut cursor = raw_eip2718;
    let signed = Signed::<TxEip1559>::eip2718_decode(&mut cursor).map_err(|e| {
        ExecError::RlpDecodeError(Cow::Owned(format!("EIP-2718 decode failed: {e}")))
    })?;
    if !cursor.is_empty() {
        return Err(ExecError::RlpDecodeError(Cow::Borrowed(
            "unexpected trailing bytes after signed EIP-1559 transaction",
        )));
    }
    let recovered_sender = signed.recover_signer().map_err(|_| {
        ExecError::SignerError(Cow::Borrowed(
            "ECDSA signer recovery failed on signed EIP-1559 tx",
        ))
    })?;
    let tx_hash = keccak256(raw_eip2718);
    let (tx, _sig, cached_hash) = signed.into_parts();
    if tx_hash != cached_hash {
        return Err(ExecError::RlpDecodeError(Cow::Borrowed(
            "recomputed keccak256 tx hash disagreed with decoded envelope hash",
        )));
    }
    Ok((tx, recovered_sender, tx_hash))
}

/// Pre-broadcast byte-identity verifier (`FC-01`).
///
/// Decodes the exact raw EIP-2718 bytes about to be submitted to `eth_sendRawTransaction`,
/// recovers the signer via `k256`, and asserts that `(sender, chain_id, nonce, to, value, input,
/// max_fee_per_gas, max_priority_fee_per_gas, gas_limit, access_list)` are byte-identical to
/// `sealed` and `expected_fees`.
///
/// # Errors
///
/// Returns [`ExecError::SenderMismatch`], [`ExecError::EnvelopeTampered`], or
/// [`ExecError::RlpDecodeError`] on any single-bit discrepancy.
pub fn verify_signed_tx_matches_sealed(
    raw_eip2718: &[u8],
    tx_index: u32,
    expected_chain: Chain,
    expected_sender: Address,
    sealed: &SealedTxEnvelope,
    expected_fees: Eip1559FeeParams,
) -> Result<B256, ExecError> {
    let (decoded, recovered_sender, tx_hash) = decode_and_recover_eip1559_raw_rlp(raw_eip2718)?;
    if recovered_sender != expected_sender {
        return Err(ExecError::SenderMismatch {
            expected: expected_sender,
            signer: recovered_sender,
        });
    }
    if decoded.chain_id != expected_chain.chain_id().0 {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "chain_id",
        });
    }
    if decoded.nonce != sealed.nonce {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "nonce",
        });
    }
    if decoded.to != TxKind::Call(sealed.to) {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "to",
        });
    }
    if decoded.value != sealed.value {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "value",
        });
    }
    if decoded.input.as_ref() != sealed.data.as_ref() {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "input",
        });
    }
    if decoded.max_fee_per_gas != expected_fees.max_fee_per_gas {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "max_fee_per_gas",
        });
    }
    if decoded.max_priority_fee_per_gas != expected_fees.max_priority_fee_per_gas {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "max_priority_fee_per_gas",
        });
    }
    if decoded.gas_limit != expected_fees.gas_limit {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "gas_limit",
        });
    }
    if !decoded.access_list.0.is_empty() {
        return Err(ExecError::EnvelopeTampered {
            tx_index,
            field: "access_list",
        });
    }
    Ok(tx_hash)
}

/// Gas limit of the zero-value self-send that cancels an expired EOA transaction (DD-42).
///
/// A transfer to an account without code costs exactly the intrinsic 21 000 gas, and the gate
/// refuses EIP-7702-delegated holders (DD-37), so the cancel never needs more.
pub const CANCEL_GAS_LIMIT: u64 = 21_000;

/// The EIP-1559 fees one transaction offers: what DD-05 keeps out of the executable id and the
/// approval caps per chain ([`FeeCeiling`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxFees {
    /// `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
}

impl TxFees {
    /// Checks both fees against `ceiling`.
    ///
    /// # Errors
    ///
    /// Returns the first fee above its ceiling.
    pub const fn within(self, ceiling: &FeeCeiling) -> Result<(), CeilingBreach> {
        if self.max_fee_per_gas > ceiling.max_fee_per_gas {
            return Err(CeilingBreach::MaxFee {
                offered: self.max_fee_per_gas,
                ceiling: ceiling.max_fee_per_gas,
            });
        }
        if self.max_priority_fee_per_gas > ceiling.max_priority_fee_per_gas {
            return Err(CeilingBreach::PriorityFee {
                offered: self.max_priority_fee_per_gas,
                ceiling: ceiling.max_priority_fee_per_gas,
            });
        }
        Ok(())
    }
}

/// One signed EIP-1559 transaction of an executable: the exact bytes the gate certifies and
/// `Broadcaster::submit_executable` journals and sends (design §5.10).
///
/// The fields are private and come from decoding the signed bytes, so the fees, gas limit and
/// hash a gate checks are the ones the network will see. It is built by [`sign_eoa_executable`],
/// [`sign_cancel`] or, for bytes an external wallet signed, [`SignedEnvelope::decode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEnvelope {
    chain: Chain,
    sender: Address,
    to: Address,
    tx: TxEip1559,
    tx_hash: B256,
    raw: Bytes,
}

impl SignedEnvelope {
    /// Decodes externally signed EIP-2718 bytes (`hpm apply --submit-signed`) and recovers their
    /// signer.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::RlpDecodeError`] or [`ExecError::SignerError`] for bytes that are not
    /// one signed EIP-1559 transaction, and [`ExecError::ForeignEnvelope`] for one on another
    /// chain, one that creates a contract, one that carries an access list and one whose priority
    /// fee is above its fee cap.
    pub fn decode(chain: Chain, raw: Bytes) -> Result<Self, ExecError> {
        let (tx, sender, tx_hash) = decode_and_recover_eip1559_raw_rlp(&raw)?;
        Self::checked(chain, sender, tx, tx_hash, raw)
    }

    /// Wraps a transaction this crate signed.
    fn from_signed(chain: Chain, signed: SignedEip1559Tx) -> Result<Self, ExecError> {
        Self::checked(
            chain,
            signed.sender,
            signed.tx,
            signed.tx_hash,
            signed.raw_eip2718,
        )
    }

    fn checked(
        chain: Chain,
        sender: Address,
        tx: TxEip1559,
        tx_hash: B256,
        raw: Bytes,
    ) -> Result<Self, ExecError> {
        let refuse = |field| Err(ExecError::ForeignEnvelope { field });
        let TxKind::Call(to) = tx.to else {
            return refuse(EnvelopeField::To);
        };
        if tx.chain_id != chain.chain_id().0 {
            return refuse(EnvelopeField::ChainId);
        }
        if !tx.access_list.0.is_empty() {
            return refuse(EnvelopeField::AccessList);
        }
        if tx.max_priority_fee_per_gas > tx.max_fee_per_gas {
            return refuse(EnvelopeField::MaxPriorityFeePerGas);
        }
        Ok(Self {
            chain,
            sender,
            to,
            tx,
            tx_hash,
            raw,
        })
    }

    /// Chain the transaction is signed for.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// The recovered signer.
    #[must_use]
    pub const fn sender(&self) -> Address {
        self.sender
    }

    /// Account nonce.
    #[must_use]
    pub const fn nonce(&self) -> u64 {
        self.tx.nonce
    }

    /// Called address (never a contract creation).
    #[must_use]
    pub const fn to(&self) -> Address {
        self.to
    }

    /// Native value.
    #[must_use]
    pub const fn value(&self) -> U256 {
        self.tx.value
    }

    /// Calldata.
    #[must_use]
    pub fn input(&self) -> &[u8] {
        self.tx.input.as_ref()
    }

    /// Offered fees.
    #[must_use]
    pub const fn fees(&self) -> TxFees {
        TxFees {
            max_fee_per_gas: self.tx.max_fee_per_gas,
            max_priority_fee_per_gas: self.tx.max_priority_fee_per_gas,
        }
    }

    /// Gas limit.
    #[must_use]
    pub const fn gas_limit(&self) -> u64 {
        self.tx.gas_limit
    }

    /// `keccak256` of the signed bytes.
    #[must_use]
    pub const fn tx_hash(&self) -> B256 {
        self.tx_hash
    }

    /// The exact EIP-2718 bytes `eth_sendRawTransaction` receives.
    #[must_use]
    pub const fn raw_eip2718(&self) -> &Bytes {
        &self.raw
    }

    /// The first field in which this envelope is not `expected` on `chain`, if any (fees and
    /// gas limit are not compared: DD-05 keeps them out of the executable id).
    #[must_use]
    pub fn differs_from(&self, chain: Chain, expected: &EoaTx) -> Option<EnvelopeField> {
        if self.chain != chain {
            Some(EnvelopeField::ChainId)
        } else if self.sender != expected.from {
            Some(EnvelopeField::From)
        } else if self.tx.nonce != expected.nonce {
            Some(EnvelopeField::Nonce)
        } else if self.to != expected.to {
            Some(EnvelopeField::To)
        } else if self.tx.value != expected.value {
            Some(EnvelopeField::Value)
        } else if self.input() != expected.data.as_ref() {
            Some(EnvelopeField::Input)
        } else {
            None
        }
    }
}

/// The EOA transaction of `exe`, or [`ApprovalMismatchReason::SafeEnvelope`].
///
/// # Errors
///
/// Returns [`ExecError::ApprovalMismatch`] for a Safe executable.
pub(crate) const fn eoa_tx(exe: &SealedExecutable) -> Result<&EoaTx, ExecError> {
    match &exe.envelope {
        Envelope::Eoa(tx) => Ok(tx),
        Envelope::Safe(_) => Err(ExecError::ApprovalMismatch {
            executable: exe.id,
            reason: ApprovalMismatchReason::SafeEnvelope,
        }),
    }
}

/// The zero-value self-send at `tx`'s nonce that cancels it once its approval expired (DD-42).
#[must_use]
pub const fn cancel_tx(tx: &EoaTx) -> EoaTx {
    EoaTx {
        from: tx.from,
        nonce: tx.nonce,
        to: tx.from,
        value: U256::ZERO,
        data: AlloyBytes::new(),
    }
}

/// Signs the EOA transaction of `exe` with `fees` and `gas_limit` (design §5.10).
///
/// The gate ([`crate::verify_executable_gate`]) then checks the fees and gas limit against the
/// approval; this function only checks that `signer` is the executable's sender.
///
/// # Errors
///
/// Returns [`ExecError::ApprovalMismatch`] for a Safe executable, [`ExecError::SenderMismatch`]
/// when `signer` is not the executable's sender, and the signing errors of
/// [`sign_eoa_tx_to_raw_rlp`].
pub fn sign_eoa_executable(
    signer: &ExecutionSigner,
    exe: &SealedExecutable,
    fees: &TxFees,
    gas_limit: u64,
) -> Result<SignedEnvelope, ExecError> {
    sign_for(signer, exe.chain, eoa_tx(exe)?, fees, gas_limit)
}

/// Signs the zero-value self-send that cancels the EOA transaction of `exe` at its nonce, with
/// [`CANCEL_GAS_LIMIT`] (DD-42). [`crate::verify_cancel`] decides whether it may be sent.
///
/// # Errors
///
/// As [`sign_eoa_executable`].
pub fn sign_cancel(
    signer: &ExecutionSigner,
    exe: &SealedExecutable,
    fees: &TxFees,
) -> Result<SignedEnvelope, ExecError> {
    let cancel = cancel_tx(eoa_tx(exe)?);
    sign_for(signer, exe.chain, &cancel, fees, CANCEL_GAS_LIMIT)
}

fn sign_for(
    signer: &ExecutionSigner,
    chain: Chain,
    tx: &EoaTx,
    fees: &TxFees,
    gas_limit: u64,
) -> Result<SignedEnvelope, ExecError> {
    if signer.address() != tx.from {
        return Err(ExecError::SenderMismatch {
            expected: tx.from,
            signer: signer.address(),
        });
    }
    let unsigned = TxEip1559 {
        chain_id: chain.chain_id().0,
        nonce: tx.nonce,
        gas_limit,
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        to: TxKind::Call(tx.to),
        value: tx.value,
        access_list: AccessList::default(),
        input: AlloyBytes::from(Bytes::clone(&tx.data.0)),
    };
    SignedEnvelope::from_signed(chain, sign_owned_eoa_tx_to_raw_rlp(signer, unsigned)?)
}

/// Writes a fresh secp256k1 key to a new Web3 V3 keystore at `path`, encrypted with
/// `passphrase`, and returns its address (design §5.10).
///
/// This is how fork proofs and Safe owners get keys: the key is generated and encrypted inside
/// this crate and never leaves it, and no command takes a key in a flag (`INV-CLI-06`). The file
/// is created exclusively (an existing file is never overwritten) and, on Unix, readable by its
/// owner only. A [`KeystoreSigner`] over `path` and the same passphrase signs with the key.
///
/// # Errors
///
/// Returns [`ExecError::KeystoreError`] if `passphrase` is empty, or `path` exists, has no UTF-8
/// file name, or cannot be created or written; a partly written file is removed.
pub fn write_encrypted_keystore(
    path: &Path,
    passphrase: &SecretPassphrase,
) -> Result<Address, ExecError> {
    if passphrase.as_slice().is_empty() {
        return Err(ExecError::KeystoreError(Cow::Borrowed(
            "keystore passphrase must not be empty",
        )));
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(ExecError::KeystoreError(Cow::Borrowed(
            "keystore path needs a UTF-8 file name",
        )))?;
    let dir = path.parent().unwrap_or_else(|| Path::new(""));
    create_owner_only(path)?;
    let written = encrypt_fresh_key(dir, name, passphrase);
    if written.is_err() {
        // Best effort: the error below is the one worth reporting.
        drop(fs::remove_file(path));
    }
    written
}

/// Creates `path`, failing if it exists; on Unix with mode `0600`.
fn create_owner_only(path: &Path) -> Result<(), ExecError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).map(drop).map_err(|e| {
        ExecError::KeystoreError(Cow::Owned(format!(
            "cannot create keystore {}: {e}",
            path.display()
        )))
    })
}

fn encrypt_fresh_key(
    dir: &Path,
    name: &str,
    passphrase: &SecretPassphrase,
) -> Result<Address, ExecError> {
    let fresh = PrivateKeySigner::random_with(&mut OsRng);
    let mut key = fresh.to_bytes();
    let written = PrivateKeySigner::encrypt_keystore(
        dir,
        &mut OsRng,
        key.as_slice(),
        passphrase.as_slice(),
        Some(name),
    );
    key.0.zeroize();
    drop(fresh);
    let (stored, _uuid) = written.map_err(|_| {
        ExecError::KeystoreError(Cow::Borrowed("failed writing the encrypted keystore"))
    })?;
    Ok(stored.address())
}

const fn validate_fee_params(fees: Eip1559FeeParams) -> Result<(), ExecError> {
    if fees.gas_limit == 0 {
        return Err(ExecError::SignerError(Cow::Borrowed(
            "EIP-1559 gas_limit must be > 0",
        )));
    }
    if fees.max_priority_fee_per_gas > fees.max_fee_per_gas {
        return Err(ExecError::SignerError(Cow::Borrowed(
            "EIP-1559 max_priority_fee_per_gas exceeds max_fee_per_gas",
        )));
    }
    Ok(())
}

/// Whether [`assemble_signed_eip1559_prehashed`] must execute ECDSA `k256` public-key recovery
/// against `expected_sender` (`#74`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryVerifyMode {
    /// Run full `k256` ECDSA public-key recovery against `expected_sender` (`FC-01`; mandatory
    /// for all externally supplied signatures).
    Verify,
    /// Skip redundant recovery because [`ExecutionSigner::sign_prehash`] already verified
    /// `recover_address_from_prehash(&signature_hash) == signer.address()`.
    AlreadyVerifiedBySigner,
}

fn assemble_signed_eip1559_prehashed(
    tx: TxEip1559,
    signature_hash: B256,
    signature: Signature,
    expected_sender: Address,
    verify_mode: RecoveryVerifyMode,
) -> Result<SignedEip1559Tx, ExecError> {
    match verify_mode {
        RecoveryVerifyMode::Verify => {
            verify_recovered_address(&signature, &signature_hash, expected_sender)?;
        }
        RecoveryVerifyMode::AlreadyVerifiedBySigner => {}
    }
    let signed = Signed::new_unchecked(tx, signature, B256::ZERO);
    let encoded_len = signed.eip2718_encoded_length();
    let mut raw_buf = Vec::with_capacity(encoded_len);
    signed.eip2718_encode(&mut raw_buf);
    let tx_hash = keccak256(&raw_buf);
    let (inner_tx, _sig, _cached) = signed.into_parts();
    Ok(SignedEip1559Tx {
        tx_hash,
        sender: expected_sender,
        tx: inner_tx,
        raw_eip2718: Bytes::from(raw_buf),
        signature_hash,
    })
}

fn assemble_signed_eip1559(
    tx: TxEip1559,
    signature: Signature,
    expected_sender: Address,
) -> Result<SignedEip1559Tx, ExecError> {
    let signature_hash = tx.signature_hash();
    assemble_signed_eip1559_prehashed(
        tx,
        signature_hash,
        signature,
        expected_sender,
        RecoveryVerifyMode::Verify,
    )
}

fn verify_recovered_address(
    sig: &Signature,
    digest: &B256,
    expected: Address,
) -> Result<(), ExecError> {
    let recovered = sig
        .recover_address_from_prehash(digest)
        .map_err(|_| ExecError::SignerError(Cow::Borrowed("ECDSA public-key recovery failed")))?;
    if recovered != expected {
        return Err(ExecError::SenderMismatch {
            expected,
            signer: recovered,
        });
    }
    Ok(())
}

const PARALLEL_SIGN_MIN_TXS: usize = 4;
const MAX_SIGN_WORKERS: usize = 8;

static CACHED_SIGN_PARALLELISM: OnceLock<usize> = OnceLock::new();

#[inline]
fn sign_worker_count(tx_count: usize) -> usize {
    if tx_count < PARALLEL_SIGN_MIN_TXS {
        return 1;
    }
    let cpus = *CACHED_SIGN_PARALLELISM.get_or_init(|| {
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
    });
    cpus.clamp(1, MAX_SIGN_WORKERS).min(tx_count >> 1).max(1)
}

fn sign_one_eip1559_with_ephemeral(
    ephemeral: &PrivateKeySigner,
    expected_sender: Address,
    tx: TxEip1559,
) -> Result<SignedEip1559Tx, ExecError> {
    let signature_hash = tx.signature_hash();
    let signature = ephemeral
        .sign_hash_sync(&signature_hash)
        .map_err(|_| ExecError::SignerError(Cow::Borrowed("ECDSA prehash signing failed")))?;
    verify_recovered_address(&signature, &signature_hash, expected_sender)?;
    assemble_signed_eip1559_prehashed(
        tx,
        signature_hash,
        signature,
        expected_sender,
        RecoveryVerifyMode::AlreadyVerifiedBySigner,
    )
}

type SignChunkResult = Result<Vec<SignedEip1559Tx>, ExecError>;

fn sign_sealed_txs_with_ephemeral(
    ephemeral: &PrivateKeySigner,
    expected_sender: Address,
    chain: Chain,
    txs: &[SealedTxEnvelope],
    fees: Eip1559FeeParams,
) -> Result<Vec<SignedEip1559Tx>, ExecError> {
    let workers = sign_worker_count(txs.len());
    if workers <= 1 {
        let mut signed = Vec::with_capacity(txs.len());
        for sealed in txs {
            let tx = build_eip1559_from_sealed(chain, sealed, fees);
            signed.push(sign_one_eip1559_with_ephemeral(
                ephemeral,
                expected_sender,
                tx,
            )?);
        }
        return Ok(signed);
    }

    let chunk_size = txs.len().div_ceil(workers);
    let mut chunks = txs.chunks(chunk_size);
    let Some(first_chunk) = chunks.next() else {
        return Ok(Vec::new());
    };
    let tail_chunks: Vec<&[SealedTxEnvelope]> = chunks.collect();

    let sign_chunk = |chunk: &[SealedTxEnvelope]| -> Result<Vec<SignedEip1559Tx>, ExecError> {
        let mut out = Vec::with_capacity(chunk.len());
        for sealed in chunk {
            let tx = build_eip1559_from_sealed(chain, sealed, fees);
            out.push(sign_one_eip1559_with_ephemeral(
                ephemeral,
                expected_sender,
                tx,
            )?);
        }
        Ok(out)
    };

    let (first_res, tail_results): (SignChunkResult, Vec<SignChunkResult>) =
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(tail_chunks.len());
            for chunk in tail_chunks {
                handles.push(scope.spawn(move || sign_chunk(chunk)));
            }
            let first = sign_chunk(first_chunk);
            let mut rest = Vec::with_capacity(handles.len());
            for handle in handles {
                let chunk_res = handle.join().unwrap_or_else(|_| {
                    Err(ExecError::SignerError(Cow::Borrowed(
                        "ECDSA signing worker panicked",
                    )))
                });
                rest.push(chunk_res);
            }
            (first, rest)
        });

    let mut signed = Vec::with_capacity(txs.len());
    signed.extend(first_res?);
    for chunk_res in tail_results {
        signed.extend(chunk_res?);
    }
    Ok(signed)
}

fn sign_eoa_txs_with_ephemeral(
    ephemeral: &PrivateKeySigner,
    expected_sender: Address,
    txs: Vec<TxEip1559>,
) -> Result<Vec<SignedEip1559Tx>, ExecError> {
    // Validate all fee parameters sequentially up front so lowest-index fee errors always fire
    // before any signing work (matching exact sequential error precedence).
    for tx in &txs {
        validate_fee_params(Eip1559FeeParams {
            max_fee_per_gas: tx.max_fee_per_gas,
            max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
            gas_limit: tx.gas_limit,
        })?;
    }

    let total = txs.len();
    let workers = sign_worker_count(total);
    if workers <= 1 {
        let mut signed = Vec::with_capacity(total);
        for tx in txs {
            signed.push(sign_one_eip1559_with_ephemeral(
                ephemeral,
                expected_sender,
                tx,
            )?);
        }
        return Ok(signed);
    }

    let chunk_size = total.div_ceil(workers);
    let mut tx_slots: Vec<Option<TxEip1559>> = txs.into_iter().map(Some).collect();
    let mut chunks = tx_slots.chunks_mut(chunk_size);
    let Some(first_chunk) = chunks.next() else {
        return Ok(Vec::new());
    };
    let tail_chunks: Vec<&mut [Option<TxEip1559>]> = chunks.collect();

    let sign_chunk = |chunk: &mut [Option<TxEip1559>]| -> Result<Vec<SignedEip1559Tx>, ExecError> {
        let mut out = Vec::with_capacity(chunk.len());
        for slot in chunk {
            if let Some(tx) = slot.take() {
                out.push(sign_one_eip1559_with_ephemeral(
                    ephemeral,
                    expected_sender,
                    tx,
                )?);
            }
        }
        Ok(out)
    };

    let (first_res, tail_results): (SignChunkResult, Vec<SignChunkResult>) =
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(tail_chunks.len());
            for chunk in tail_chunks {
                handles.push(scope.spawn(move || sign_chunk(chunk)));
            }
            let first = sign_chunk(first_chunk);
            let mut rest = Vec::with_capacity(handles.len());
            for handle in handles {
                let chunk_res = handle.join().unwrap_or_else(|_| {
                    Err(ExecError::SignerError(Cow::Borrowed(
                        "ECDSA signing worker panicked",
                    )))
                });
                rest.push(chunk_res);
            }
            (first, rest)
        });

    let mut signed = Vec::with_capacity(total);
    signed.extend(first_res?);
    for chunk_res in tail_results {
        signed.extend(chunk_res?);
    }
    Ok(signed)
}

fn ephemeral_signer_from_slice(key_bytes: &[u8; 32]) -> Result<PrivateKeySigner, ExecError> {
    let mut key_copy = Zeroizing::new(*key_bytes);
    let mut b256 = B256::new(*key_copy);
    key_copy.zeroize();
    let result = PrivateKeySigner::from_bytes(&b256);
    b256.0.zeroize();
    result
        .map_err(|_| ExecError::SignerError(Cow::Borrowed("invalid secp256k1 private key scalar")))
}

fn ephemeral_signer_from_material(key: &SecretKeyMaterial) -> Result<PrivateKeySigner, ExecError> {
    ephemeral_signer_from_slice(key.as_bytes())
}

fn derive_address_from_material(key: &SecretKeyMaterial) -> Result<Address, ExecError> {
    let ephemeral = ephemeral_signer_from_material(key)?;
    let addr = ephemeral.address();
    drop(ephemeral);
    Ok(addr)
}

#[cfg(test)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "fixtures shared with the gate, journal and broadcaster tests; `pub` would trip unreachable_pub"
)]
pub(crate) mod tests {
    use alloy_primitives::{address, bytes};
    use hpm_domain::ExecutableId;
    use hpm_execution_ir::model::IntentIndex;

    use super::*;

    /// A local signer over the scalar `seed` (never zero).
    pub(crate) fn local_signer(seed: u8) -> ExecutionSigner {
        let mut scalar = [0_u8; 32];
        if let Some(last) = scalar.last_mut() {
            *last = seed.max(1);
        }
        ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_zeroized_bytes(&mut scalar).expect("valid scalar"),
        )
    }

    /// An EOA executable of `from` at `step` and `nonce`, calling a fixed target.
    pub(crate) fn eoa_executable(from: Address, step: u16, nonce: u64) -> SealedExecutable {
        SealedExecutable {
            id: ExecutableId(B256::repeat_byte(
                0x10_u8.wrapping_add(u8::try_from(step).unwrap_or(0)),
            )),
            step,
            chain: Chain::Base,
            envelope: Envelope::Eoa(EoaTx {
                from,
                nonce,
                to: address!("0x00000000000000000000000000000000000000a1"),
                value: U256::from(7_u8),
                data: bytes!(
                    "0x095ea7b3000000000000000000000000000000000000000000000000000000000000002a"
                ),
            }),
            bounds: Vec::new(),
            code_pins: Vec::new(),
            gas_ceiling: 180_000,
            deadline: 1_794_001_800,
            verify: Vec::new(),
            intents: vec![IntentIndex(u32::from(step))],
        }
    }

    pub(crate) const FEES: TxFees = TxFees {
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000,
    };

    fn passphrase(text: &str) -> SecretPassphrase {
        SecretPassphrase::from_string(text.to_owned())
    }

    #[test]
    fn keystore_write_then_load_signs_with_the_fresh_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("owner.json");
        let address = write_encrypted_keystore(&path, &passphrase("correct horse")).expect("write");
        assert!(!address.is_zero(), "a fresh key has an address");

        let signer = ExecutionSigner::KeystoreFile(
            KeystoreSigner::new(
                path,
                address,
                KeystorePassphraseSource::InMemory(passphrase("correct horse")),
            )
            .expect("keystore exists"),
        );
        let exe = eoa_executable(address, 0, 3);
        let envelope = sign_eoa_executable(&signer, &exe, &FEES, 90_000).expect("sign");
        assert_eq!(envelope.sender(), address, "the keystore key signs");
        let decoded = SignedEnvelope::decode(Chain::Base, Bytes::clone(envelope.raw_eip2718()))
            .expect("decode");
        assert_eq!(
            decoded, envelope,
            "decoding the signed bytes gives the same envelope"
        );
    }

    #[test]
    fn keystore_wrong_passphrase_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("owner.json");
        let address = write_encrypted_keystore(&path, &passphrase("right")).expect("write");
        let signer = KeystoreSigner::new(
            path,
            address,
            KeystorePassphraseSource::InMemory(passphrase("wrong")),
        )
        .expect("keystore exists");
        let err = signer
            .sign_prehash(&B256::repeat_byte(1))
            .expect_err("a wrong passphrase cannot decrypt");
        assert!(matches!(err, ExecError::KeystoreError(_)), "{err:?}");
    }

    #[test]
    fn keystore_is_never_overwritten_and_keys_are_fresh() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = dir.path().join("a.json");
        let second = dir.path().join("b.json");
        let a = write_encrypted_keystore(&first, &passphrase("p")).expect("write a");
        let b = write_encrypted_keystore(&second, &passphrase("p")).expect("write b");
        assert_ne!(a, b, "every call generates a fresh key");

        let before = fs::read(&first).expect("read");
        let err = write_encrypted_keystore(&first, &passphrase("p")).expect_err("exists");
        assert!(matches!(err, ExecError::KeystoreError(_)), "{err:?}");
        assert_eq!(
            fs::read(&first).expect("read"),
            before,
            "the existing key is untouched"
        );

        let missing_dir = dir.path().join("missing").join("c.json");
        assert!(
            write_encrypted_keystore(&missing_dir, &passphrase("p")).is_err(),
            "a missing directory fails"
        );
    }

    #[cfg(unix)]
    #[test]
    fn keystore_file_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("owner.json");
        let _address = write_encrypted_keystore(&path, &passphrase("p")).expect("write");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
    }

    #[test]
    fn signed_envelope_compares_bytes_not_fees() {
        let signer = local_signer(3);
        let exe = eoa_executable(signer.address(), 0, 9);
        let tx = eoa_tx(&exe).expect("an EOA executable");
        let cheap = sign_eoa_executable(&signer, &exe, &FEES, 90_000).expect("sign");
        let dear = TxFees {
            max_fee_per_gas: 3_000_000_000,
            max_priority_fee_per_gas: 2_000_000,
        };
        let repriced = sign_eoa_executable(&signer, &exe, &dear, 95_000).expect("sign");
        assert_ne!(
            cheap.tx_hash(),
            repriced.tx_hash(),
            "fees change the signed hash"
        );
        assert_eq!(cheap.differs_from(Chain::Base, tx), None, "{cheap:?}");
        assert_eq!(repriced.differs_from(Chain::Base, tx), None, "{repriced:?}");
        assert_eq!(repriced.fees(), dear, "fees come from the signed bytes");
        assert_eq!(
            repriced.gas_limit(),
            95_000,
            "gas limit comes from the signed bytes"
        );

        let mut other = tx.clone();
        other.nonce = 10;
        assert_eq!(
            cheap.differs_from(Chain::Base, &other),
            Some(EnvelopeField::Nonce)
        );
        assert_eq!(
            cheap.differs_from(Chain::Optimism, tx),
            Some(EnvelopeField::ChainId)
        );

        let cancel = sign_cancel(&signer, &exe, &FEES).expect("sign cancel");
        assert_eq!(
            cancel.differs_from(Chain::Base, &cancel_tx(tx)),
            None,
            "{cancel:?}"
        );
        assert_eq!(cancel.to(), signer.address(), "a self-send");
        assert_eq!(cancel.gas_limit(), CANCEL_GAS_LIMIT, "intrinsic gas only");

        let stranger = local_signer(4);
        assert!(
            matches!(
                sign_eoa_executable(&stranger, &exe, &FEES, 90_000),
                Err(ExecError::SenderMismatch { .. })
            ),
            "only the executable's sender signs it"
        );
        assert!(
            matches!(
                SignedEnvelope::decode(Chain::Optimism, Bytes::clone(cheap.raw_eip2718())),
                Err(ExecError::ForeignEnvelope {
                    field: EnvelopeField::ChainId
                })
            ),
            "bytes signed for Base are not an Optimism envelope"
        );
    }

    /// Signs `tx` with `signer` without the local signer's fee checks, as an external wallet
    /// might.
    fn externally_signed(signer: &ExecutionSigner, tx: TxEip1559) -> Bytes {
        let signature = signer
            .sign_prehash(&tx.signature_hash())
            .expect("sign prehash");
        assemble_signed_eip1559(tx, signature, signer.address())
            .expect("assemble")
            .raw_eip2718
    }

    #[test]
    fn signed_envelope_decode_refuses_bytes_no_gate_accepts() {
        let signer = local_signer(3);
        let call = TxEip1559 {
            chain_id: Chain::Base.chain_id().0,
            nonce: 9,
            gas_limit: 90_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000,
            to: TxKind::Call(signer.address()),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: AlloyBytes::new(),
        };
        let decoded = SignedEnvelope::decode(Chain::Base, externally_signed(&signer, call.clone()))
            .expect("a plain call decodes");
        assert_eq!(
            (decoded.sender(), decoded.to(), decoded.nonce()),
            (signer.address(), signer.address(), 9)
        );
        let cases = [
            (
                TxEip1559 {
                    to: TxKind::Create,
                    ..call.clone()
                },
                EnvelopeField::To,
            ),
            (
                TxEip1559 {
                    access_list: AccessList(vec![alloy_eips::eip2930::AccessListItem {
                        address: signer.address(),
                        storage_keys: Vec::new(),
                    }]),
                    ..call.clone()
                },
                EnvelopeField::AccessList,
            ),
            (
                TxEip1559 {
                    max_priority_fee_per_gas: 2_000_000_001,
                    ..call
                },
                EnvelopeField::MaxPriorityFeePerGas,
            ),
        ];
        for (tx, field) in cases {
            let refused = SignedEnvelope::decode(Chain::Base, externally_signed(&signer, tx));
            assert!(
                matches!(refused, Err(ExecError::ForeignEnvelope { field: found }) if found == field),
                "{field}: {refused:?}"
            );
        }
    }

    #[test]
    fn keystore_refuses_an_empty_passphrase() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("owner.json");
        let refused = write_encrypted_keystore(&path, &passphrase(""))
            .expect_err("an empty passphrase protects nothing");
        assert!(
            matches!(refused, ExecError::KeystoreError(_)),
            "{refused:?}"
        );
        assert!(!path.exists(), "no file is created");
    }

    #[test]
    fn parallel_batch_signing_matches_single_tx_bit_for_bit_and_preserves_error_precedence() {
        let mut scalar = [0_u8; 32];
        if let Some(last) = scalar.last_mut() {
            *last = 0x42;
        }
        let signer = LocalPrivateKeySigner::from_zeroized_bytes(&mut scalar).expect("valid scalar");
        let fees = Eip1559FeeParams {
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000,
            gas_limit: 200_000,
        };
        let target = address!("0x1111111111111111111111111111111111111111");

        for count in [0usize, 1, 3, 4, 7, 16, 33, 64] {
            let sealed_txs: Vec<SealedTxEnvelope> = (0..count)
                .map(|i| SealedTxEnvelope {
                    to: target,
                    value: U256::from(i),
                    nonce: u64::try_from(i).expect("index fits u64"),
                    data: Bytes::from(vec![
                        0xa9,
                        0x05,
                        0x9c,
                        0xbb,
                        u8::try_from(i & 0xFF).expect("u8"),
                    ]),
                })
                .collect();
            let batch_sealed = signer
                .sign_bundle_envelopes(Chain::Base, &sealed_txs, fees)
                .expect("sealed batch signs");
            assert_eq!(batch_sealed.len(), count);
            for (i, got) in batch_sealed.iter().enumerate() {
                let slice = sealed_txs.get(i..=i).expect("valid index");
                let single = signer
                    .sign_bundle_envelopes(Chain::Base, slice, fees)
                    .expect("single sealed tx signs");
                assert_eq!(
                    Some(got),
                    single.first(),
                    "sealed mismatch at index {i} for N={count}"
                );
            }

            let eoa_txs: Vec<TxEip1559> = sealed_txs
                .iter()
                .map(|s| build_eip1559_from_sealed(Chain::Base, s, fees))
                .collect();
            let batch_eoa = signer.sign_eoa_txs_batch(eoa_txs).expect("eoa batch signs");
            assert_eq!(
                batch_eoa, batch_sealed,
                "eoa vs sealed mismatch for N={count}"
            );
        }

        // Lowest-index fee validation error precedence must hold even on large parallel batches.
        let mut invalid_batch: Vec<TxEip1559> = (0u64..16)
            .map(|nonce| TxEip1559 {
                chain_id: Chain::Base.chain_id().0,
                nonce,
                gas_limit: 90_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
                to: TxKind::Call(target),
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: AlloyBytes::new(),
            })
            .collect();
        if let Some(tx) = invalid_batch.get_mut(3) {
            tx.max_priority_fee_per_gas = tx.max_fee_per_gas.saturating_add(1);
        }
        if let Some(tx) = invalid_batch.get_mut(11) {
            tx.gas_limit = 0;
        }
        let err = signer
            .sign_eoa_txs_batch(invalid_batch)
            .expect_err("invalid priority fee at index 3 must fail");
        assert!(
            matches!(
                err,
                ExecError::SignerError(ref msg)
                    if msg.contains("max_priority_fee_per_gas exceeds max_fee_per_gas")
            ),
            "expected priority-fee error from index 3 before gas_limit=0 at index 11, got {err:?}"
        );
    }
}
