// 0.3.4: terms of one search stage run together (capped), results and credits stay
// as they were, and time_filter is accepted where a tool takes days.
// Mirrors python/tests/test_parallel_search.py.
import test from "node:test";
import assert from "node:assert/strict";
import { ThreatClusterClient } from "../dist/client.js";
import { ToolRunner, validateArgs, windowToDays } from "../dist/tools.js";

const KEY = "tc_live_unitTESTkey_0123456789abcdef0123456789";
// The first term answers last, so order cannot come from arrival.
const DELAY = { alpha: 60, beta: 30, gamma: 10 };

function api({ hits = {}, fail = null } = {}) {
  const s = { now: 0, peak: 0, terms: [], left: 100 };
  const fetchImpl = async (url) => {
    const q = new URL(String(url)).searchParams;
    const term = q.get("keyword") || q.get("q");
    s.terms.push(term);
    s.now += 1;
    s.peak = Math.max(s.peak, s.now);
    s.left -= 1;
    const headers = { "X-Request-Cost": "1", "X-RateLimit-Limit": "100", "X-RateLimit-Remaining": String(s.left), "Content-Type": "application/json" };
    await new Promise((r) => setTimeout(r, DELAY[term] ?? 20));
    s.now -= 1;
    if (term === fail) return new Response(JSON.stringify({ detail: "boom" }), { status: 500, headers });
    const rows = (hits[term] || []).map((c) => ({ cluster_id: c, title: c, threat_score: 50 }));
    return new Response(JSON.stringify({ threats: rows, clusters: rows, entities: [], dark_web: [], time_filter: q.get("time_filter"), lookback_days: 7 }), { status: 200, headers });
  };
  const client = new ThreatClusterClient(KEY, { base: "https://api.test/api/public/v1", site: "https://site.test", keySource: "env", fetchImpl });
  return { s, runner: new ToolRunner(client) };
}

test("terms run together and keep their order", async () => {
  const { s, runner } = api({ hits: { alpha: ["a1"], beta: ["b1"], gamma: ["g1"] } });
  const out = await runner.run("search_threats", { query: "alpha", alternatives: ["beta", "gamma"], days: 7 });
  assert.equal(s.peak, 3);
  assert.deepEqual(out.terms_searched, ["alpha", "beta", "gamma"]);
  assert.deepEqual(out.clusters.map((c) => c.cluster_id), ["a1", "b1", "g1"]);
  assert.equal(out.api_calls, 3);
  assert.equal(out.cost, 3);
  assert.equal(out.budget.remaining, 97);
});

test("never more than three at once and the call cap holds", async () => {
  const { s, runner } = api();
  const out = await runner.run("search_threats", { query: "alpha", alternatives: [...Array(8).keys()].map((i) => `term${i}`), days: 7 });
  assert.equal(s.peak, 3);
  assert.equal(out.api_calls, 8);
  assert.equal(s.terms.length, 8);
});

test("a failed term raises and stops later batches", async () => {
  const { s, runner } = api({ fail: "beta" });
  await assert.rejects(runner.run("search_threats", { query: "alpha", alternatives: ["beta", "gamma", "late"], days: 7 }));
  assert.ok(!s.terms.includes("late"));
});

test("search_everything words run together", async () => {
  const { s, runner } = api();
  const out = await runner.run("search_everything", { query: "alpha beta gamma" });
  assert.equal(s.peak, 3);
  assert.equal(out.cost, 4);
});

test("time_filter works where a tool takes days", () => {
  for (const [v, d] of [["7d", 7], ["24h", 1], ["1h", 1], ["48h", 2], [" 30D ", 30], [14, 14], ["soon", "soon"]]) assert.equal(windowToDays(v), d);
  const schema = { type: "object", required: [], properties: { days: { type: "integer", minimum: 1, maximum: 90, default: 7 } } };
  const alias = { time_filter: "days" };
  assert.deepEqual(validateArgs(schema, { time_filter: "24h" }, alias), { days: 1 });
  assert.deepEqual(validateArgs(schema, { time_filter: "24h", days: 30 }, alias), { days: 30 });
  assert.throws(() => validateArgs(schema, { time_filter: "soon" }, alias));
});
