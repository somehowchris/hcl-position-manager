import type { Sample } from "@/components/studio/foundation/shared";
import { signGates, studioFixtures } from "../shared/studioFixtures";

const { review, onboarding } = studioFixtures;
const { certificate, dual_valuation: value } = review.tier_1_clean;
const gateway = onboarding.readiness.components.find((c) => c.component === "erpc");

export const sample: Sample = {
  block: certificate.block_ref,
  observed: review.frozen_unix_secs,
  staleAge: signGates.StaleBlockPin.pin_age_secs,
  maxAge: signGates.StaleBlockPin.max_age_secs,
  gateway: gateway?.detail ?? "No local gateway configured.",
  mark: value.onchain_mark_base,
  solo: value.swap_realizable_base,
  joint: value.joint_realizable_base,
  gap: value.inefficiency_gap_base,
  fees: value.friction_breakdown.protocol_exit_fees_base,
  gas: value.friction_breakdown.gas_cost_base,
  slippage: value.friction_breakdown.slippage_base,
};
