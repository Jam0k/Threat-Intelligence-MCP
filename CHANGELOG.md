# Changelog

All notable changes to `threatcluster-mcp` (both the PyPI and npm packages; they share a version).
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.3.5] - 2027-01-02

### Added
- Three more skills in the Claude and ChatGPT plugins: ransomware group, exposure check, and region and sector report.

### Changed
- `create_alert_rule` and `create_cve_alert` are marked `openWorldHint: true`, because their alerts go out by email and webhook.
- `get_threat`: the attack flow and hunting query options no longer name a plan.
- A story without an attack flow or hunting queries now says so, instead of "nothing matches".
- `lookup_ioc` and `get_vulnerability`: a rate limit part way through a batch keeps the results so far and lists the rest under `not_checked`.
- A refused scope now explains that an agent key keeps the scopes chosen when it was made.

## [0.3.4] - 2027-01-01

### Added
- A Claude plugin (`claude-plugin/`) with five skills: get started, threat brief, supplier check, CVE triage and
  indicator check. The ChatGPT plugin ships the same five.

### Changed
- `search_threats` and `search_everything` fetch the terms of one search step together, up to 3 at a time. Results,
  credits and the 8-call cap are the same.

### Fixed
- `leak_site_victims`: the `victim` filter is matched by the API over every listing in the window. It used to look only
  at the newest rows the plan returns, so a free key could miss a company that was listed.
- `time_filter` ("24h", "7d") is accepted by the tools that take `days`.

## [0.3.3] - 2026-12-11

### Added
- `get_threat` takes `include_attack_flow`: the attacker's steps in order, mapped to MITRE ATT&CK, with the
  outlets that report each step and up to 3 MITRE D3FEND countermeasures per step (Starter plan, 3 credits).
- `get_threat` takes `include_hunt_queries`: threat hunting queries for the cluster, each a Sigma rule with its
  Microsoft KQL and Splunk SPL conversions, built from the cluster's own indicators (Starter plan, 5 credits).
- Either option on a plan without it, or on a cluster with nothing built yet, returns a note on that key instead
  of failing the whole call.

## [0.3.2] - 2026-12-07

### Fixed
- `ransomware_trends`: `change_pct_second_half_vs_first` now compares complete weeks only. The API returns the
  current, unfinished week last and can return a partial week first, which inflated the change. `victims_weekly` is
  still returned as the API sent it, and the new `latest_week_partial` field says whether its last week is the current one.
- `get_vulnerability` and the other CVE results use the CVSS v4 score, severity and vector when a CVE has no v3 score.
  The `cvss` object gains `version` ("3.x" or "4.0"), and the CVE examples in a `create_cve_alert` preview gain `cvss_version`.
- `leak_site_victims`: the group, country and sector filters now apply to the tally (`by_group`, `by_sector`,
  `by_country`, `window_total_listings`) as well as the listings. The `victim` name filter still applies to the listings only.
- `daily_brief`: the country and sector filters now apply to the ransomware tally (`listings_in_period`,
  `most_active_groups`) as well as the newest listings.

## [0.3.1] - 2026-12-05

### Changed
- `openWorldHint: false` on the tools that act only on the caller's own account: `my_feed`, `my_alerts`,
  `list_customers`, `my_rules`, `api_budget` and the six account tools. This follows OpenAI's app review guidelines.

## [0.3.0] - 2026-12-05

### Added
- 17 tools (27 in all), 11 of them read-only:
  - Indicators: `lookup_ioc` (up to 25 IPs, domains, URLs or hashes, defanged accepted) and `recent_iocs`.
  - Reporting: `daily_brief` (a morning or weekly brief in one call) and `early_signals` (early warnings and breaking stories).
  - Entities: `related_entities` (co-occurring malware, ATT&CK techniques, CVEs, actors).
  - Ransomware: `ransomware_group`, `ransomware_trends` and `watch_hits` (names checked against leak sites).
  - The account: `my_feed` (watched topics or a saved feed), `my_alerts` and `list_customers` (MSSP scoping via `customer_id`).
- `get_vulnerability` takes `cve_ids` (up to 20) and reports affected products and versions from CPE data.
- `api_budget` asks `GET /me` (0 credits): plan, credits used today, key scopes.
- Six tools that change the account, each marked `readOnlyHint: false` so clients ask before running them:
  - `manage_watches` adds and removes watched topics; free keys can use it through the new `watches:write` scope.
  - `create_alert_rule` creates an incident rule and `create_cve_alert` a CVE rule. Both return a preview of what the
    rule would have matched recently.
  - `my_rules` lists the account's rules and `delete_rule` removes one.
  - `create_feed` creates a saved feed.
  Tools may carry their own `annotations` in tools.json.
- Five workflow prompts: `daily_brief`, `investigate_indicator`, `exposure_check`, `actor_brief`, `cve_triage`.
- Argument aliases in the spec (`arg_aliases`), so guessed names such as `cluster_id` or `query` work. A list
  argument accepts a comma-separated string.

### Changed
- Out-of-range integers are clamped instead of refused.
- Default row counts are 10 for `newest_threats`, `leak_site_victims` and `exploited_vulnerabilities`.
- Links carry `utm_source=mcp`.
- Email-type entities and indicators are withheld from results.
- Cluster rows no longer carry `urgency`.
- `search_everything` keeps widening until it has at least 8 hits across at least 2 buckets.
- These were previously fixes on the hosted endpoint only; the packages and `https://threatcluster.io/mcp` now run
  identical code.

## [0.2.8] - 2026-11-22

### Added
- Tool results carry the API's `notice` when a call returned one: a plan clamp (rows,
  lookback, paging), free-tier field trimming, the 24-hour delay on free leak-site
  victim data, a Starter trial that started with the call (`trial_started`,
  `trial_ends`), and the checkout link once the account's trial is spent
  (`checkout_url`). Several distinct notices in one tool call are merged. Additive:
  nothing renamed. Refusals already carry the notice sentence in the error message.

## [0.2.7] - 2026-11-17

### Added
- Official MCP registry listing (`io.github.Jam0k/threatcluster`): `mcpName` in the npm
  package, `mcp-name` marker in the PyPI README, refreshed `listings/server.json` (current
  schema, hosted remote `https://threatcluster.io/mcp` alongside the npm/PyPI packages) and
  a `publish-mcp.yml` workflow that publishes it via GitHub OIDC. (0.2.6 was burned
  on a namespace-case mismatch: the registry namespace is `io.github.Jam0k`, case-sensitive.)

## [0.2.5] - 2026-10-15

### Changed
- `search_everything` passes the API's own account of the query through: `terms_searched`
  (aliases and spacing variants the API searched), `corrected_to` (typo retry), `did_you_mean`,
  `indicator` (for an IP, hash, domain, email or URL: seen in the corpus or not, with feed
  confidence) and the server's `matched_stage`. An indicator answer is a result, not an empty corpus.
- Node: `@modelcontextprotocol/sdk` 1.32, `hono` 4.13.13, `ip-address` 10.7.4 (three Dependabot alerts).
- READMEs link the API, get-started, guide, reference and feed pages (0.2.4 carried the first of these).

## [0.1.0] - 2026-09-04

### Added
- First release. Ten read-only tools over the ThreatCluster public API v1: `search_threats`,
  `search_everything`, `newest_threats`, `get_threat`, `leak_site_victims`, `lookup_entity`,
  `get_vulnerability`, `exploited_vulnerabilities`, `trending_entities`, `api_budget`.
- One prompt, `threatcluster_analyst`, with the citation rules.
- Single tool spec (`tools/tools.json`) shared by the Python (`uvx threatcluster-mcp`) and
  Node (`npx -y threatcluster-mcp`) packages; replay tests assert byte-identical output.
- Credential resolution: `THREATCLUSTER_API_KEY`, then `TC_REFRESH_TOKEN`, then the tc-cli store.
- Budget tracking from `X-Request-Cost` / `X-RateLimit-*` headers; `cost` and `budget` on every result.
- Error mapping: 401 (key hint + free-key URL), 403 (scope / lookback + plan), 429 (`Retry-After`), 404.
- Key redaction on every string that reaches the MCP transport; leak tests over raw stdout/stderr.
