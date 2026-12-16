// Presentation-only fixtures for the isolated studio. No production transport or export.
import { computeEip1559SigningHash, toChecksumAddress } from "@/lib/evm/eip1559Hash";
import { formatUtcTimestamp } from "@/lib/format/amount";
import { coSignerBrief, signingHandoff, studioFixtures, walletVerification } from "../../../../stories/studio/shared/studioFixtures";

export {
  coSignerBrief, createStudioSpies, mismatchedPrompt, signGates, signingHandoff, signingIntents,
  walletVerification, STUDIO_NOW, type WalletVerificationView,
} from "../../../../stories/studio/shared/studioFixtures";

export type Candidate = { option: "A" | "B" | "C" };
export const clean = studioFixtures.review.tier_1_clean;
export const deadline = formatUtcTimestamp(coSignerBrief.shelf_life_unix_ms / 1000);
export const expires = formatUtcTimestamp(signingHandoff.expires_at_unix_ms / 1000);
const [preview] = studioFixtures.review.unsigned_tx_preview;
if (!preview) throw new Error("Missing fixture 01 transaction");

function transaction(tx: typeof studioFixtures.review.unsigned_tx_preview[number]) {
  const signingHash = computeEip1559SigningHash({
    chainId: BigInt(tx.chain_id), nonce: BigInt(tx.nonce), gasLimit: BigInt(tx.gas_limit),
    maxFeePerGas: BigInt(tx.max_fee_per_gas_wei), maxPriorityFeePerGas: BigInt(tx.max_priority_fee_per_gas_wei),
    to: tx.to, value: BigInt(tx.value_wei), dataHex: tx.data_hex,
  });
  return {
    ...tx, to: toChecksumAddress(tx.to), from: toChecksumAddress(tx.from),
    method: walletVerification.EOA.method_label, signingHash,
    // Display the unsigned fields as a preview document. Spies only receive the inert marker.
    json: JSON.stringify({ studio: "preview-only", unsignedPreview: tx }, null, 2),
  };
}

export const firstTx = transaction(preview);
// The second illustrative call advances the nonce. Never broadcast either preview.
export const transactions = [firstTx, transaction({ ...preview, tx_index: 1, nonce: preview.nonce + 1 })] as const;
export type Transaction = typeof firstTx;

// The shared display views supply abbreviations only. These studio prompts carry
// their own full values so the comparison never relies on a prefix and suffix.
const passkeyChallenge = "0xa1a1" + "58dc".repeat(14) + "a1a1";
export const fullPrompts = {
  Safe: { ...walletVerification.Safe, target: firstTx.to },
  EOA: { ...walletVerification.EOA, target: firstTx.to },
  "EIP-712": walletVerification["EIP-712"],
  Passkey: { ...walletVerification.Passkey, challenge: passkeyChallenge },
};
