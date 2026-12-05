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
    "my_feed", "my_alerts", "list_customers", "manage_watches", "create_alert_rule", "create_cve_alert", "my_rules",
    "delete_rule", "create_feed", "api_budget"]);
});

const PUBLIC_ENDPOINTS = new Set(["/threats", "/threats/{identifier}", "/threats/{identifier}/iocs", "/search",
  "/darkweb/ransomware/victims", "/darkweb/ransomware/victims/facets", "/entities/search", "/entities/{type}/{value}",
  "/entities/trending", "/vulnerabilities", "/vulnerabilities/{cve_id}",
  "/iocs/lookup", "/iocs/feed", "/early-warning", "/breaking", "/darkweb/ransomware/group/{group_name}",
  "/darkweb/trends", "/entities/{type}/{value}/related", "/feeds", "/feed", "/alerts", "/darkweb/keyword-hits",
  "/mssp/customers", "/me", "/keywords", "/alert-rules", "/cve-alerts"]);
const WRITE_ENDPOINTS = new Set(["/keywords", "/keywords/{keyword}", "/alert-rules", "/alert-rules/{rule_uuid}/test", "/cve-alerts",
  "/cve-alerts/{rule_uuid}/test", "/alert-rules/{rule_uuid}", "/cve-alerts/{rule_uuid}", "/feeds"]);

test("endpoints: reads are public GETs; only the account tools write, and they say so", () => {
  for (const t of toolSpecs()) {
    for (const ep of t.endpoints) {
      const i = ep.indexOf(" ");
      const method = ep.slice(0, i), path = ep.slice(i + 1).split("?")[0];
      if (method === "GET") {
        assert.ok(PUBLIC_ENDPOINTS.has(path), ep);
      } else {
        assert.ok((method === "POST" || method === "DELETE") && WRITE_ENDPOINTS.has(path), ep);
        assert.equal(t.annotations?.readOnlyHint, false, t.name);
      }
    }
  }
});
