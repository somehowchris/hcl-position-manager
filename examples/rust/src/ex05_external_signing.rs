//! SDK Example 05: External HSM/MPC/hardware-wallet EIP-1559 envelope export & byte-identity check.

// #region external_signing
use alloy_primitives::{Address, B256, U256, address};
use bytes::Bytes;
use hpm_domain::{Chain, ExecutionId};
use hpm_exec::{
    Eip1559FeeParams, ExecutionSigner, ExternalWalletMode, LocalPrivateKeySigner,
    assemble_externally_signed_eip1559_tx, build_unsigned_eip1559_envelope,
    verify_signed_tx_matches_sealed,
};
use hpm_execution_ir::SealedTxEnvelope;

/// Builds a sealed unsigned EIP-1559 envelope for external signing, demonstrates signature
/// re-assembly, and verifies byte-for-byte identity against the sealed envelope.
///
/// # Errors
///
/// Returns an error string if signing or sealed verification fails.
pub fn export_and_verify_external_eip1559() -> Result<String, String> {
    // Ephemeral non-production test key used strictly inside this offline example.
    let mut key_bytes = [0u8; 32];
    key_bytes[31] = 1;
    let local = LocalPrivateKeySigner::from_zeroized_bytes(&mut key_bytes)
        .map_err(|e| format!("signer init failed: {e}"))?;
    let external_signer = ExecutionSigner::LocalPrivateKey(local);
    let sender: Address = external_signer.address();

    let sealed = SealedTxEnvelope {
        to: address!("0xcA11bde05977b3631167028862bE2a173976CA11"),
        value: U256::ZERO,
        nonce: 7,
        data: Bytes::from_static(&[0x82, 0xad, 0x56, 0xcb]),
    };
    let fees = Eip1559FeeParams {
        max_fee_per_gas: 12_000_000,
        max_priority_fee_per_gas: 2_000_000,
        gas_limit: 260_000,
    };

    // 1. Export unsigned envelope (contains exact EIP-1559 signature_hash for hardware wallets).
    let envelope = build_unsigned_eip1559_envelope(
        ExecutionId(B256::repeat_byte(0x11)),
        0,
        Chain::Base,
        sender,
        &sealed,
        fees,
        ExternalWalletMode::QrOffline,
    );

    // 2. External HSM/hardware device signs ONLY `envelope.signature_hash`.
    let sig = external_signer
        .sign_prehash(&envelope.signature_hash)
        .map_err(|e| format!("external sign failed: {e}"))?;

    // 3. Reassemble & verify decoded RLP + recovered sender match `sealed` byte-for-byte.
    let signed = assemble_externally_signed_eip1559_tx(Chain::Base, sender, &sealed, fees, sig)
        .map_err(|e| format!("assemble failed: {e}"))?;
    let verified_hash =
        verify_signed_tx_matches_sealed(&signed.raw_eip2718, 0, Chain::Base, sender, &sealed, fees)
            .map_err(|e| format!("sealed verification failed: {e}"))?;

    Ok(format!("{verified_hash:#x}"))
}
// #endregion external_signing
