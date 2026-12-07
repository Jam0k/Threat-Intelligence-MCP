// 0.3.2: ransomware_trends compares complete weeks only, CVEs without a v3
// score fall back to CVSS v4, and the leak-site tally follows the filters.
// Mirrors python/tests/test_fixes_032.py.
import test from "node:test";
import assert from "node:assert/strict";
import { ThreatClusterClient } from "../dist/client.js";
import { Shaper, ToolRunner, cvssOf, weekMonday } from "../dist/tools.js";

const KEY = "tc_live_unitTESTkey_0123456789abcdef0123456789";
const PREFIX = "/api/public/v1";

/** A client whose fetch answers from `bodies` by path ("METHOD path" for writes) and records each URL. */
function stub(bodies) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const path = u.pathname.slice(PREFIX.length);
    const method = (init.method || "GET").toUpperCase();
    calls.push({ path: method === "GET" ? path : `${method} ${path}`, params: Object.fromEntries(u.searchParams) });
    const body = bodies[method === "GET" ? path : `${method} ${path}`] ?? {};
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Request-Cost": "1", "Content-Type": "application/json" } });
  };
  const client = new ThreatClusterClient(KEY, { base: "https://api.test" + PREFIX, site: "https://site.test", keySource: "env", fetchImpl });
  return { client, calls };
}

// 7 entries for weeks=6: a partial leading week, five complete weeks, then the current week.
const WEEKLY = [["2026-10-26", 1], ["2026-11-02", 10], ["2026-11-09", 10], ["2026-11-16", 10],
  ["2026-11-23", 10], ["2026-11-30", 20], ["2026-12-07", 99]].map(([week, count]) => ({ week, count }));

async function trends(now, weekly = WEEKLY, weeks = 6) {
  const runner = new ToolRunner(stub({ "/darkweb/trends": { victims_weekly: weekly } }).client);
  runner.now = () => now;
  return runner.run("ransomware_trends", { weeks, top_groups: 5 });
}

test("weekMonday is the UTC Monday", () => {
  assert.equal(weekMonday(new Date("2026-12-07T00:00:00Z")), "2026-12-07");
  assert.equal(weekMonday(new Date("2026-12-09T12:00:00Z")), "2026-12-07");
  assert.equal(weekMonday(new Date("2026-12-13T23:59:00Z")), "2026-12-07");
  assert.equal(weekMonday(new Date("2026-12-14T00:00:00Z")), "2026-12-14");
});

test("trends drops the current week and the leading extra", async () => {
  const out = await trends(new Date("2026-12-09T12:00:00Z"));
  assert.equal(out.latest_week_partial, true);
  assert.equal(out.change_pct_second_half_vs_first, 100); // 10,10 | 10,10,20
  assert.deepEqual(out.victims_weekly.map((w) => w.week), WEEKLY.map((w) => w.week)); // as returned
  assert.match(out.note, /complete weeks only/);
});

test("trends keeps the last week once it is over", async () => {
  const out = await trends(new Date("2026-12-14T00:00:00Z"));
  assert.equal(out.latest_week_partial, false);
  assert.equal(out.change_pct_second_half_vs_first, 330); // 10,10,10 | 10,20,99
});

test("trends without extra weeks drops only the current one", async () => {
  const out = await trends(new Date("2026-12-09T00:00:00Z"), WEEKLY.slice(1), 6);
  assert.equal(out.latest_week_partial, true);
  assert.equal(out.change_pct_second_half_vs_first, 100);
});

test("trends empty", async () => {
  const out = await trends(new Date("2026-12-09T00:00:00Z"), []);
  assert.equal(out.latest_week_partial, false);
  assert.equal(out.change_pct_second_half_vs_first, null);
});

const V4_ONLY = { cve_id: "CVE-2026-58073", cvss_v3_score: null, cvss_v3_severity: null, cvss_v3_vector: null,
  cvss_v4_score: "9.5", cvss_v4_severity: "CRITICAL",
  cvss_v4_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" };

test("cvss falls back to v4 as a number", () => {
  const [block, vector] = cvssOf(V4_ONLY);
  assert.deepEqual(block, { score: 9.5, severity: "CRITICAL", version: "4.0" });
  assert.ok(vector.startsWith("CVSS:4.0/"));
  assert.deepEqual(cvssOf({ cvss_v3_score: 9.8, cvss_v3_severity: "CRITICAL", cvss_v4_score: "9.3" })[0],
    { score: 9.8, severity: "CRITICAL", version: "3.x" });
  assert.deepEqual(cvssOf({})[0], { score: null, severity: null, version: null });
  assert.equal(cvssOf({ cvss_v4_score: "n/a" })[0].score, "n/a"); // not a number: left as sent
});

test("get_vulnerability uses v4 when v3 is missing", async () => {
  const { client } = stub({ "/vulnerabilities/CVE-2026-58073": V4_ONLY });
  const out = await new ToolRunner(client).run("get_vulnerability", { cve_id: "CVE-2026-58073" });
  assert.deepEqual(out.cvss, { score: 9.5, severity: "CRITICAL", version: "4.0", vector: V4_ONLY.cvss_v4_vector });
  assert.deepEqual(new Shaper("https://site.test").cve(V4_ONLY, false).cvss, { score: 9.5, severity: "CRITICAL", version: "4.0" });
});

test("cve alert preview examples use v4", async () => {
  const { client } = stub({ "POST /cve-alerts/r1/test": { preview_window_days: 30, match_count: 1, matches: [V4_ONLY] } });
  const [out] = await new ToolRunner(client)._preview("/cve-alerts", "r1", "cves");
  assert.equal(out.examples[0].cvss, 9.5);
  assert.equal(out.examples[0].cvss_version, "4.0");
});

const FACETS = "/darkweb/ransomware/victims/facets";

async function leak(args) {
  const { client, calls } = stub({ "/darkweb/ransomware/victims": { victims: [] }, [FACETS]: { groups: [{ value: "akira", count: 4 }] } });
  const out = await new ToolRunner(client).run("leak_site_victims", { days: 7, limit: 10, ...args });
  return [out, calls.find((c) => c.path === FACETS).params];
}

test("leak-site tally takes the filters", async () => {
  const [out, params] = await leak({ group: "akira", country: "us", sector: "Healthcare", victim: "acme" });
  assert.deepEqual(params, { days: "7", group: "akira", country: "US", sector: "Healthcare" }); // never the victim filter
  assert.equal(out.window_total_listings, 4);
  assert.match(out.note, /matches the group, country and sector filters/);
});

test("leak-site tally unfiltered by default", async () => {
  const [, params] = await leak({});
  assert.deepEqual(params, { days: "7" });
});

async function brief(args) {
  const { client, calls } = stub({ [FACETS]: { groups: [{ value: "akira", count: 4 }] } });
  const out = await new ToolRunner(client).run("daily_brief", { period: "24h", include_watch_feed: false, ...args });
  assert.equal(out.ransomware.listings_in_period, 4);
  return calls.find((c) => c.path === FACETS).params;
}

test("daily_brief tally takes the filters", async () => {
  assert.deepEqual(await brief({ country: "de", sector: "Healthcare" }), { days: "1", country: "DE", sector: "Healthcare" });
  assert.deepEqual(await brief({}), { days: "1" });
});
