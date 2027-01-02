// A batch lookup stopped by a rate limit keeps the answers it already has.
// Mirrors python/tests/test_batch_rate_limit.py.
import test from "node:test";
import assert from "node:assert/strict";
import { ThreatClusterClient } from "../dist/client.js";
import { ToolRunner } from "../dist/tools.js";

const KEY = "tc_live_unitTESTkey_0123456789abcdef0123456789";

function run(tool, args, allowed, status = 429) {
  let calls = 0;
  const fetchImpl = async (url) => {
    calls += 1;
    const json = { "Content-Type": "application/json" };
    if (calls > allowed) return new Response(JSON.stringify({ detail: { error: "rate_limit_exceeded", message: "slow down" } }), { status, headers: { ...json, "Retry-After": "31" } });
    return new Response(JSON.stringify({ cve_id: new URL(String(url)).pathname.split("/").pop(), clusters: [], count: 0 }), { status: 200, headers: { ...json, "X-Request-Cost": "1" } });
  };
  const client = new ThreatClusterClient(KEY, { base: "https://api.test/api/public/v1", site: "https://site.test", keySource: "env", fetchImpl });
  return new ToolRunner(client).run(tool, args);
}

for (const [tool, arg, items, count] of [
  ["lookup_ioc", "indicators", ["1.1.1.1", "2.2.2.2", "3.3.3.3"], "checked"],
  ["get_vulnerability", "cve_ids", ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"], "count"],
]) {
  test(`${tool}: results before a rate limit are kept`, async () => {
    const out = await run(tool, { [arg]: items }, 2);
    assert.equal(out[count], 2);
    assert.deepEqual(out.not_checked, items.slice(2));
    assert.match(out.stopped, /in 31 seconds/);
  });
  test(`${tool}: nothing looked up, or another failure, is still an error`, async () => {
    await assert.rejects(run(tool, { [arg]: items }, 0), (e) => e.status === 429);
    await assert.rejects(run(tool, { [arg]: items }, 2, 500));
    const out = await run(tool, { [arg]: items }, 9);
    assert.equal(out[count], 3);
    assert.ok(!("not_checked" in out) && !("stopped" in out));
  });
}
