// Presentation data only. No wallet transport, eligibility predicate or executable export.
import fleet from "../../../../../fixtures/ui/04-ledger-wall-fleet-500.json";
import { normalizePortfolioResponse } from "@/lib/api/adapters";

export { fleet };
export const fleetPortfolio = normalizePortfolioResponse(fleet);
