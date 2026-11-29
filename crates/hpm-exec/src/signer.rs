//! Isolated key-custody signer wrappers (`ExecutionSigner`) and exact EIP-1559 RLP signing /
//! recovery helpers (`OFFCHAIN_EVM_DEVSECOPS §1`, `FC-01`).
//!
//! `hpm-exec` is the SOLE production crate permitted to import `alloy-signer-local`.
//! Every in-memory secret buffer is wrapped in `ZeroizeOnDrop` with redacted `Debug` output that
//! NEVER prints key bytes or lengths.

use std::borrow::Cow;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use alloy_consensus::{SignableTransaction, Signed, TxEip1559};
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, Signature, TxKind, U256, keccak256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use bytes::Bytes;
use hpm_domain::{Chain, ExecutionId};
use hpm_execution_ir::SealedTxEnvelope;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::ExecError;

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

    /// Decrypts the keystore strictly on demand, signs `digest`, verifies recovered address, and
    /// immediately drops & zeroizes the ephemeral key and passphrase.
    fn sign_prehash(&self, digest: &B256) -> Result<Signature, ExecError> {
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

        let sig = ephemeral
            .sign_hash_sync(digest)
            .map_err(|_| ExecError::SignerError(Cow::Borrowed("keystore ECDSA signing failed")))?;
        drop(ephemeral);
        verify_recovered_address(&sig, digest, self.expected_address)?;
        Ok(sig)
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
        input: AlloyBytes::from(sealed.data.clone()),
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
        input: sealed.data.clone(),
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
    sign_eoa_tx_to_raw_rlp(signer, &tx)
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
    validate_fee_params(Eip1559FeeParams {
        max_fee_per_gas: tx.max_fee_per_gas,
        max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
        gas_limit: tx.gas_limit,
    })?;
    let signature_hash = tx.signature_hash();
    let signature = signer.sign_prehash(&signature_hash)?;
    let expected_sender = signer.address();
    assemble_signed_eip1559(tx.clone(), signature, expected_sender)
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

fn assemble_signed_eip1559(
    tx: TxEip1559,
    signature: Signature,
    expected_sender: Address,
) -> Result<SignedEip1559Tx, ExecError> {
    let signature_hash = tx.signature_hash();
    verify_recovered_address(&signature, &signature_hash, expected_sender)?;
    let signed = tx.into_signed(signature);
    let encoded_len = signed.eip2718_encoded_length();
    let mut raw_buf = Vec::with_capacity(encoded_len);
    signed.eip2718_encode(&mut raw_buf);
    let tx_hash = *signed.hash();
    let (inner_tx, _sig, _cached) = signed.into_parts();
    Ok(SignedEip1559Tx {
        tx_hash,
        sender: expected_sender,
        tx: inner_tx,
        raw_eip2718: Bytes::from(raw_buf),
        signature_hash,
    })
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

fn ephemeral_signer_from_material(key: &SecretKeyMaterial) -> Result<PrivateKeySigner, ExecError> {
    let mut key_copy = Zeroizing::new(*key.as_bytes());
    let mut b256 = B256::new(*key_copy);
    key_copy.zeroize();
    let result = PrivateKeySigner::from_bytes(&b256);
    b256.0.zeroize();
    result
        .map_err(|_| ExecError::SignerError(Cow::Borrowed("invalid secp256k1 private key scalar")))
}

fn derive_address_from_material(key: &SecretKeyMaterial) -> Result<Address, ExecError> {
    let ephemeral = ephemeral_signer_from_material(key)?;
    let addr = ephemeral.address();
    drop(ephemeral);
    Ok(addr)
}
