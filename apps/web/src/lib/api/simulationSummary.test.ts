import assert from "node:assert/strict";
import test from "node:test";
import { NextRequest } from "next/server";
import { POST } from "../../app/api/hpm/[...path]/route";
import { simulateHclSource } from "./client";
import { mintSignedSessionCookie } from "./session";

const path = "/api/hpm/v1/simulate";
const optIn = "x-hpm-simulate-summary";
const simulation = {
  schema_version: "1.0.0",
  plan_id: `0x${"1".repeat(64)}`,
  execution_id: `0x${"2".repeat(64)}`,
  approval_digest: `0x${"3".repeat(64)}`,
  confirmation_tier: "tier_1_clean",
  simulation_mode: "live_fork",
  can_approve: true,
  signable: true,
  certificate: { expires_at_unix_secs: 123 },
  report: {
    schema_version: "1.0.0",
    success: true,
    risk_alerts: [{ blocks_approval: false }],
    gas_breakdown: { tx_gas_used: 123456 },
    decoded_events: Array(150).fill({ event_name: "Transfer", summary: "synthetic" }),
  },
  dual_valuation: { inefficiency_gap_bps: 21 },
};

test("Score's simulation summary preserves the verdict, identifiers and metrics", async () => {
  const previous = globalThis.fetch;
  const env = process.env;
  const secret = "local-simulation-test";
  const { cookieValue, sid } = await mintSignedSessionCookie(secret);
  process.env = { ...env, HPM_SESSION_TOKEN: secret, HPM_SESSION_COOKIE_SECRET: secret, HPM_DEMO: "0" };
  try {
    async function check(payload: unknown, compact: boolean, mode = "normal") {
      const body = JSON.stringify(payload);
      let reply: Response | undefined;
      let upstreamRequests = 0;
      globalThis.fetch = async (input, init) => {
        const headers = new Headers(init?.headers);
        if (input !== path) {
          upstreamRequests++;
          assert.equal(headers.get("x-hpm-session"), `${secret}:${sid}`);
          assert.equal(headers.get(optIn), null);
          return new Response(body, { headers: { "Content-Type": "application/json" } });
        }
        headers.set("cookie", `hpm_sid=${cookieValue}`);
        if (mode === "legacy") headers.delete(optIn);
        if (mode === "no-transform") headers.set("Cache-Control", "no-transform");
        const req = new NextRequest(`http://127.0.0.1:3000${path}`, { method: "POST", headers, body: init?.body });
        const res = await POST(req, { params: Promise.resolve({ path: ["v1", "simulate"] }) });
        reply = res.clone();
        return res;
      };
      const result = await simulateHclSource("", "base", undefined, simulation.plan_id);
      assert.equal(upstreamRequests, 1);
      assert.ok(reply);
      assert.equal(reply.headers.get("cache-control"), "no-store, no-transform");
      assert.equal(reply.headers.get(optIn), compact ? "1" : null);
      const text = await reply.text();
      if (compact) {
        assert.ok(text.length < 1024);
        const summary = JSON.parse(text);
        assert.equal(summary.signable, false);
        assert.equal(summary.certificate, undefined);
        assert.equal(summary.report.decoded_events, undefined);
      } else {
        assert.equal(text, body);
      }
      return result;
    }

    await check(simulation, false, "no-transform");
    const report = simulation.report;
    for (const changes of [
      {},
      { simulation_mode: "offline_witness", dual_valuation: { inefficiency_gap_bps: null } },
      { can_approve: false },
      { confirmation_tier: "blocked_hazard" },
      { confirmation_tier: "tier_2_caution_digest" },
      { report: { ...report, success: false } },
      { report: { ...report, risk_alerts: [...report.risk_alerts, { blocks_approval: true }] } },
    ]) {
      const payload = { ...simulation, ...changes };
      const full = await check(payload, false, "legacy");
      assert.ok(full.ok);
      assert.deepEqual(await check(payload, true), full);
    }

    for (const changes of [
      { source: "demo" },
      { passed: false },
      { can_approve: undefined },
      { report: { ...report, decoded_events: [] } },
      { report: { ...report, risk_alerts: [{}] } },
      { report: { ...report, success: undefined } },
      { schema_version: "2.0.0" },
      { execution_id: "invalid" },
      { confirmation_tier: "unknown" },
    ]) {
      await check({ ...simulation, ...changes }, false);
    }
  } finally {
    process.env = env;
    globalThis.fetch = previous;
  }
});
