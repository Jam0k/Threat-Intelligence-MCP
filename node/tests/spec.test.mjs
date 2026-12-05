import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { HERE, ROOT, SPEC } from "./helpers.mjs";
import { loadSpec, SpecSchema, toolSpecs } from "../dist/tools.js";

test("node/tools.json is byte-identical to tools/tools.json", () => {
  assert.equal(readFileSync(join(HERE, "..", "tools.json"), "utf8"), readFileSync(join(ROOT, "tools", "tools.json"), "utf8"));
});

test("spec parses under the strict zod schema and matches the file", () => {
  assert.deepEqual(loadSpec(), SPEC);
  assert.doesNotThrow(() => SpecSchema.parse(SPEC));
  assert.throws(() => SpecSchema.parse({ ...SPEC, tools: [{ ...SPEC.tools[0], extra: 1 }] }));
});

test("tool list and order", () => {
  assert.deepEqual(toolSpecs().map((t) => t.name), ["search_threats", "search_everything", "newest_threats", "daily_brief",
    "early_signals", "get_threat", "lookup_ioc", "recent_iocs", "lookup_entity", "related_entities", "get_vulnerability",
    "exploited_vulnerabilities", "leak_site_victims", "ransomware_group", "ransomware_trends", "watch_hits", "trending_entities",
    "my_feed", "my_alerts", "list_customers", "api_budget"]);
});
