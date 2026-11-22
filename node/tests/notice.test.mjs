// 0.2.8: the API's additive `notice` (a tier clamp, the free field strip or the
// 24-hour delay, a trial that started with the call, the checkout link once the
// trial is spent) reaches the tool result instead of stopping at the client.
import test from "node:test";
import assert from "node:assert/strict";
import { ThreatClusterClient } from "../dist/client.js";
import { ToolRunner, mergeNotices } from "../dist/tools.js";

const KEY = "tc_live_unitTESTkey_0123456789abcdef0123456789";
const resp = (body) => new Response(JSON.stringify(body), { status: 200, headers: { "X-Request-Cost": "1" } });
const NOTICE = { code: "tier_clamped", message: "Free returns the listing fields only. Free data is delayed 24 hours; Starter is real-time.", trial_started: true, trial_ends: "2026-11-29T00:00:00+00:00" };

test("leak_site_victims passes the API notice through", async () => {
  const f = async (url) => (String(url).includes("/facets")
    ? resp({ groups: [{ value: "akira", count: 1 }] })
    : resp({ victims: [{ id: "1", name: "Acme", group: "akira" }], notice: NOTICE }));
  const c = new ThreatClusterClient(KEY, { base: "https://api.test/api/public/v1", site: "https://site.test", keySource: "env", fetchImpl: f });
  const out = await new ToolRunner(c).run("leak_site_victims", { days: 7, limit: 15 });
  assert.equal(out.notice.trial_started, true);
  assert.match(out.notice.message, /delayed 24 hours/);
  assert.equal(Object.prototype.hasOwnProperty.call(c, "get"), false); // tap removed
});

test("no notice, no field", async () => {
  const c = new ThreatClusterClient(KEY, { base: "https://api.test/api/public/v1", site: "https://site.test", keySource: "env", fetchImpl: async () => resp({ threats: [] }) });
  const out = await new ToolRunner(c).run("newest_threats", { time_filter: "24h", limit: 5, sort_by: "new" });
  assert.equal(out.notice, undefined);
});

test("distinct notices merge", () => {
  const m = mergeNotices([{ code: "tier_clamped", message: "A.", upgrade_url: "u" }, { message: "B.", checkout_url: "https://threatcluster.io/upgrade/starter", trial_started: true }]);
  assert.equal(m.message, "A. B."); assert.equal(m.upgrade_url, "u"); assert.equal(m.checkout_url, "https://threatcluster.io/upgrade/starter"); assert.equal(m.trial_started, true);
});
