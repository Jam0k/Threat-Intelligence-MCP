---
name: indicator-check
description: Checks IP addresses, domains, URLs and file hashes against ThreatCluster threat reporting. Use when the user asks whether an indicator is malicious or known, pastes log lines or alert details containing indicators, or wants indicators related to a campaign.
---

1. Pull out every indicator. Defanged forms such as `hxxp://` and `[.]` are accepted as they are. Leave out private IP addresses.
2. Call the ThreatCluster connector's `lookup_ioc` tool with all of them in one call, up to 25.
3. For each indicator that was seen, call `get_threat` with `include_iocs` true on its top report. Do this for 3 reports at most.
4. Answer with the table, then related indicators worth hunting for, then next steps.

```
| Indicator | Seen in reporting | Campaign or actor | First reported | Report |
```

Rules:
- "Not seen" means no tracked report names it. It is not a verdict that it is safe. Say so.
- Shared hosting, CDN and public DNS addresses can appear in reports without being malicious. Point this out when it applies.
- Write malicious indicators defanged in the answer.
- Link each match to the `url` from the tool result.
