---
name: get-started
description: How to use ThreatCluster well: call a tool before stating any threat fact, cite the url fields, watch the credit cost, and ask before changing the user's account.
---

ThreatCluster is a live cyber threat intelligence corpus. Use it whenever the user asks what is happening with a threat, actor, malware family, CVE, vendor, product, country, industry, indicator or ransomware victim.

Rules:
- Always call a tool before stating a fact about a threat. Never answer from memory.
- Every result carries `url` fields. Cite them in the answer.
- Every result carries `cost` in credits. A free key has 100 credits a day and a 7-day lookback. Call `api_budget` (free) to check what is left before a long investigation.
- Leak-site listings are claims by the groups, not confirmed breaches. Say so.
- An indicator that `lookup_ioc` reports as not seen is not a verdict that it is safe. Say so.
- Only call the account tools (`manage_watches` with add or remove, `create_alert_rule`, `create_cve_alert`, `delete_rule`, `create_feed`) when the user asks for that change. Confirm what will be created or removed.

Which tool:
- `search_threats` for named things (an actor, a product, a campaign); `search_everything` when the question spans clusters, entities and leak sites.
- `newest_threats` for "what is new today / this week".
- `get_threat` for depth on the one to three clusters that matter. Do not fetch every cluster.
- `lookup_ioc` for any IP, domain, URL or hash (up to 25 in one call); `recent_iocs` for newly reported indicators.
- `lookup_entity` for a profile of an actor, malware, tool, vendor, product, country or industry; `related_entities` for what it is reported with (malware, ATT&CK techniques, CVEs); `trending_entities` for what is rising.
- `get_vulnerability` for one CVE or up to 20; `exploited_vulnerabilities` for CVEs in a window that are in KEV or have public exploits.
- `leak_site_victims` for who was hit, by group, sector or country; `ransomware_group` for one group; `ransomware_trends` for weekly activity; `watch_hits` to check company names against every listing.
- The user's own account: `my_alerts` for alerts their rules fired, `my_rules` for their rules, `list_customers` for managed customers.
