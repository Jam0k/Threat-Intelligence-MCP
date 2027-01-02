# ThreatCluster: free threat intelligence MCP server and CTI API

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-jam0k-threat-intelligence-mcp-f1a7c2b0/badge.svg)](https://www.tensorblock.co/mcp/servers/github-jam0k-threat-intelligence-mcp-f1a7c2b0)

A free threat intelligence API (100 credits a day, no card) and an MCP server over it. Ask Claude, Cursor or any MCP client what is new, who was hit, whether a CVE is exploited, and get answers from a live corpus of deduplicated incident clusters, actor and malware profiles, CVEs with KEV and EPSS, and ransomware leak-site victims.

An [MCP](https://modelcontextprotocol.io) server that gives Claude, Cursor, VS Code, Windsurf, Zed and any other MCP client live threat intelligence from [ThreatCluster](https://threatcluster.io) ([setup guide](https://threatcluster.io/integrations/mcp)): incident clusters (one deduplicated story per incident, with a threat score, timeline and extracted entities), entity profiles (actors, malware, tools, vendors, CVEs), CVE records with KEV / EPSS / exploit status, and ransomware leak-site victims.

It is a thin, auditable wrapper over the public REST API. Every tool call is one or more requests to `https://threatcluster.io/api/public/v1` with **your** API key; nothing else leaves your machine, and there is no telemetry.

## Why this and not a feed aggregator

Most free CTI MCP servers wrap other people's indicator feeds (OTX, abuse.ch, AbuseIPDB). ThreatCluster is the corpus itself: every story is one cluster built from every source that covered it, with a threat score, a timeline and the entities extracted from the text, plus the leak-site victim list and CVE exploit status in the same API. The free key covers all of it with a 7-day lookback; paid plans extend the window. Details and the hosted endpoint (`https://threatcluster.io/mcp`) are at [threatcluster.io/about/free-api](https://threatcluster.io/about/free-api).

Published twice from one tool spec, so both are identical:

| Runtime | Install | Package |
|---|---|---|
| Python 3.10+ | `uvx threatcluster-mcp` (or `pipx run threatcluster-mcp`) | [PyPI: threatcluster-mcp](https://pypi.org/project/threatcluster-mcp/) |
| Node 18+ | `npx -y threatcluster-mcp` | [npm: threatcluster-mcp](https://www.npmjs.com/package/threatcluster-mcp) |

## 1. Get a key

Free keys carry the five read scopes, 100 credits a day, 30 requests a minute and a 7-day lookback: <https://threatcluster.io/api>. Put it in `THREATCLUSTER_API_KEY`. If you use the [`tc` CLI](https://threatcluster.io/cli) and have run `tc auth login`, the Python server picks that credential up automatically (keyring or the `~/.config/tc-cli/credentials` file); the Node server reads the file only.

## 2. Add the server

**Claude Code**

```bash
claude mcp add threatcluster -e THREATCLUSTER_API_KEY=tc_live_... -- npx -y threatcluster-mcp
# or the Python build:
claude mcp add threatcluster -e THREATCLUSTER_API_KEY=tc_live_... -- uvx threatcluster-mcp
```

**Claude Desktop** (`claude_desktop_config.json`, Settings > Developer > Edit Config)

```json
{
  "mcpServers": {
    "threatcluster": {
      "command": "npx",
      "args": ["-y", "threatcluster-mcp"],
      "env": { "THREATCLUSTER_API_KEY": "tc_live_..." }
    }
  }
}
```

**Cursor** — one-click: see [`listings/cursor-deeplink.md`](listings/cursor-deeplink.md), or add to `~/.cursor/mcp.json` / `.cursor/mcp.json`:

```json
{ "mcpServers": { "threatcluster": { "command": "npx", "args": ["-y", "threatcluster-mcp"], "env": { "THREATCLUSTER_API_KEY": "tc_live_..." } } } }
```

**VS Code** (`.vscode/mcp.json`; the input prompts for the key instead of storing it in the file)

```json
{
  "inputs": [{ "type": "promptString", "id": "tc-key", "description": "ThreatCluster API key", "password": true }],
  "servers": {
    "threatcluster": { "type": "stdio", "command": "npx", "args": ["-y", "threatcluster-mcp"], "env": { "THREATCLUSTER_API_KEY": "${input:tc-key}" } }
  }
}
```

**Windsurf** (`~/.codeium/windsurf/mcp_config.json`) — same `mcpServers` block as Claude Desktop.

**Zed** (`settings.json`)

```json
{ "context_servers": { "threatcluster": { "command": { "path": "npx", "args": ["-y", "threatcluster-mcp"], "env": { "THREATCLUSTER_API_KEY": "tc_live_..." } } } } }
```

**Gemini CLI** (hosted server, sign in when prompted; no key in a file)

```bash
gemini extensions install https://github.com/Jam0k/Threat-Intelligence-MCP
```

Check a configuration without starting a client: `THREATCLUSTER_API_KEY=... npx -y threatcluster-mcp --check` (prints where the key came from and where it will be sent — never the key).

## 3. Tools

Costs are ThreatCluster API credits (free keys: 100 a day). Every result carries `cost` (credits this call spent), `budget` (remaining today, from the response headers), `as_of`, and `url` fields on every cluster, entity, victim and CVE for citation.

27 tools: 21 read-only, plus 6 that change your account (watches, alert rules, saved feeds); clients ask before running those.

**Finding reporting**

| Tool | What it answers | API endpoint(s) | Credits |
|---|---|---|---|
| `search_threats` | Keyword search over incident clusters; phrase, then all words, then any word; `matched_stage` says which | `GET /threats?keyword=` per term | 1 per term (max 8 calls) |
| `search_everything` | Clusters, entity profiles and leak-site hits in one call | `GET /search` | 5 |
| `newest_threats` | What is new in 1h / 24h / 7d / 30d, by first report or by momentum | `GET /threats` | 1 |
| `daily_brief` | A whole morning or weekly brief in one call: top stories, early warnings, KEV adds, ransomware activity (optionally one country or sector), your watch feed | six reads | about 6 |
| `early_signals` | Single-source early warnings before wider coverage, or stories that broke across several sources within hours | `GET /early-warning`, `GET /breaking` | 1 |
| `get_threat` | Full record for one cluster: summary, timeline, articles, entities; `include_iocs` adds validated indicators, `include_attack_flow` the ATT&CK steps with sources and D3FEND countermeasures, `include_hunt_queries` Sigma/KQL/SPL hunting queries (both Starter plan) | `GET /threats/{id}` (+ `/iocs`, `/attack-flow`, `/hunt-queries`) | 1 (+1, +3, +5) |

**Indicators**

| Tool | What it answers | API endpoint(s) | Credits |
|---|---|---|---|
| `lookup_ioc` | Up to 25 IPs, domains, URLs or hashes (defanged is fine): which reports name each one, categories, extraction confidence | `GET /iocs/lookup` per indicator | 1 each |
| `recent_iocs` | Newly reported validated indicators with the reason each was judged malicious; filter by type or category (c2, phishing...) | `GET /iocs/feed` | up to 3 |

**Entities**

| Tool | What it answers | API endpoint(s) | Credits |
|---|---|---|---|
| `lookup_entity` | Profile of an actor, malware, tool, vendor, product, country, industry or CVE | `GET /entities/search` + `GET /entities/{type}/{value}` | 2 |
| `related_entities` | Pivot: the malware, ATT&CK techniques, CVEs, actors or products that co-occur with an entity | `GET /entities/search` + `/related` | 2 |
| `trending_entities` | Actors, malware, tools, vendors, CVEs, countries rising over a window | `GET /entities/trending` | 1 |

**Vulnerabilities**

| Tool | What it answers | API endpoint(s) | Credits |
|---|---|---|---|
| `get_vulnerability` | One CVE (or up to 20 with `cve_ids`): CVSS, EPSS, KEV with due date, exploits, affected products and versions | `GET /vulnerabilities/{cve_id}` | 1 each |
| `exploited_vulnerabilities` | CVEs in a window filtered to KEV / public exploit / severity / vendor / product | `GET /vulnerabilities` | 1 |

**Ransomware**

| Tool | What it answers | API endpoint(s) | Credits |
|---|---|---|---|
| `leak_site_victims` | Leak-site listings by sector / group / country / victim, plus a tally of the whole window | `GET /darkweb/ransomware/victims` + `/facets` | 2 |
| `ransomware_group` | One group: activity, victim count, tools, leak-site status, recent victims and their sectors and countries | `GET /darkweb/ransomware/group/{name}` | 1 |
| `ransomware_trends` | Victims per week, most-hit industries, most active groups week by week | `GET /darkweb/trends` | 3 |
| `watch_hits` | Are these company names, brands or domains on a leak site? | `GET /darkweb/keyword-hits` | 3 |

**Your account**

| Tool | What it answers | API endpoint(s) | Credits |
|---|---|---|---|
| `my_feed` | Incidents matching the topics your account watches, or one saved feed by name | `GET /feeds` + `GET /feed` | 1-2 |
| `my_alerts` | Alerts your rules fired, their state, and the incident or CVE each points to | `GET /alerts` (+ `/threats/{id}`) | 1 + resolved |
| `list_customers` | Managed customers on an MSSP or partner account; their id scopes `my_feed` and `my_alerts` | `GET /mssp/customers` | 1 |
| `api_budget` | Plan, credits used today, the key's scopes, and rate state | `GET /me` | 0 |

**Changing your account** (each marked `readOnlyHint: false`, so MCP clients ask before running it)

| Tool | What it does | API endpoint(s) | Credits |
|---|---|---|---|
| `manage_watches` | Watch or unwatch topics (they drive `my_feed`, the digest and feed alerts); no arguments lists them | `GET/POST/DELETE /keywords` | 1 + 1 per change |
| `create_alert_rule` | Alert on new incidents naming companies, products, actors, ransomware groups, malware, attack types, countries, industries or keywords; previews the last 7 days | `POST /alert-rules` + `/test` | 2 |
| `create_cve_alert` | Alert on CVEs by vendor, product, keyword, severity, CVSS, EPSS, KEV, exploit, ransomware use; previews the last 30 days | `POST /cve-alerts` + `/test` | 2 |
| `my_rules` | The account's alert rules with their ids | `GET /alert-rules`, `GET /cve-alerts` | 2 |
| `delete_rule` | Delete one rule by id | `DELETE /alert-rules/{id}` or `/cve-alerts/{id}` | 1 |
| `create_feed` | A saved feed from a keyword list, read with `my_feed` | `POST /feeds` | 1 |

Arguments agents commonly guess (`cluster_id` for `identifier`, `query` for `name`, a comma-separated string for a list) are accepted, and out-of-range numbers are clamped rather than refused.

**Prompts:** `threatcluster_analyst` (the analyst rules: tools first, cite every fact with the returned `url`, say what period you searched, leak-site listings are claims), plus five workflows: `daily_brief`, `investigate_indicator`, `exposure_check`, `actor_brief` and `cve_triage`.

Errors come back as MCP tool errors with the API's own message: `401` tells the agent to set `THREATCLUSTER_API_KEY` and where a free key comes from, `429` carries the `Retry-After`, `403` names the missing scope or the lookback window and the plan that lifts it.

## Guides

- [How to check if a CVE is actively exploited](docs/check-if-a-cve-is-exploited.md) - KEV, EPSS and live reporting, with curl examples for all three

## More on threatcluster.io

- [MCP server page](https://threatcluster.io/integrations/mcp), with the per-client setups: [Claude](https://threatcluster.io/integrations/claude), [OpenAI](https://threatcluster.io/integrations/openai), [Cursor](https://threatcluster.io/integrations/cursor), [VS Code](https://threatcluster.io/integrations/vscode)
- [Agent keys](https://threatcluster.io/docs/agent-keys): scoped, budgeted keys for agents
- [Free API key](https://threatcluster.io/about/free-api) and the [API reference](https://threatcluster.io/about/api-reference)
- [LLM recency benchmark](https://threatcluster.io/about/llm-recency-benchmark): grounded answers against bare-model answers on live threats

## Security

- The key is read from `THREATCLUSTER_API_KEY` (then `TC_REFRESH_TOKEN`, then the tc-cli store) and sent only as the `X-API-Key` header (or `Authorization: Bearer` for a JWT minted by `tc login`) to `THREATCLUSTER_API_BASE`.
- It is never logged, never printed by `--check`, never written to disk, and scrubbed from every error string; the test suites assert the key is absent from all stdout and stderr bytes, including on a 401 whose body quotes it.
- stdio only. No outbound connection other than the API. No analytics.
- All tools are read-only (`readOnlyHint: true`) and validate arguments against the spec before any request is made.

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `THREATCLUSTER_API_KEY` | — | your key (`tc_live_…`, `tc_agent_…`) or a bearer from `tc login` |
| `THREATCLUSTER_API_BASE` | `https://threatcluster.io/api/public/v1` | API base (self-hosted or local test servers) |
| `THREATCLUSTER_SITE` | `https://threatcluster.io` | base for the `url` fields in results |

## Repository layout

```
tools/tools.json   the single source of truth: tools, schemas, endpoint mapping, credits, prompt
python/            PyPI package (hatchling; mcp + httpx)          -> console script threatcluster-mcp
node/              npm package (TypeScript; @modelcontextprotocol/sdk + zod) -> bin threatcluster-mcp
tests/fixtures/    recorded API responses and tool outputs; both packages must replay them identically
listings/          directory manifests and submission copy (Smithery, MCP registry, Glama, mcp.so, Cursor, VS Code)
.github/workflows/ CI (both suites) and tag-triggered publishing (PyPI trusted publishing, npm provenance)
```

`python3 tools/sync_tools.py` copies the spec into both packages; CI fails if the copies drift.

## Development

```bash
pip install -e "python/[test]" && (cd python && pytest)
cd node && npm install && npm test
# live validation against a real API (spends ~30 credits, re-records tests/fixtures):
THREATCLUSTER_LIVE=1 THREATCLUSTER_API_KEY=... THREATCLUSTER_API_BASE=... pytest python/tests/test_live.py
```

Related: the [`tc` CLI](https://threatcluster.io/cli), the [API reference](https://threatcluster.io/api/public/v1/docs), the [agent-tool recipe](https://threatcluster.io/build/agent-tool) for a bare tool-calling function, and the [integration guide](https://threatcluster.io/integrations/mcp).

GPL-3.0-or-later © ThreatCluster Ltd.
