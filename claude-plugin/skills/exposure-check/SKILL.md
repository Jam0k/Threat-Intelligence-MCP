---
name: exposure-check
description: Shows which current threats affect the vendors and products a user runs, using ThreatCluster. Use when the user lists their tech stack, says "we use Fortinet and Citrix", or asks what they should worry about or patch for a named product or vendor.
---

1. List the vendors and products the user named. If they gave none, ask for them. Take the 10 that matter most if there are more, and say which you left out.
2. For each vendor, call the ThreatCluster connector's `exploited_vulnerabilities` tool with `vendor` in lower case, such as "fortinet". Use the longest `days` window the account allows.
3. Call `search_threats` for each vendor or product. Put other names for the same product in `alternatives`. Do not put different vendors in one call.
4. Call `get_threat` on the 2 or 3 stories that matter most.
5. Answer with the table, most urgent first. Then give up to 3 actions.

```
| Product | What is happening | Known exploitation | CVEs | Reported |
```

6. Offer to watch these products. Call `manage_watches` only after the user says yes.

Rules:
- You do not know the user's versions or settings. Say "check whether you run an affected version", never "you are vulnerable".
- List products with nothing found in one line. Nothing found covers the window searched only, so state the window.
- Put products under active attack above products with a high CVSS score alone.
- Link each row to the `url` from the tool result.
- If the user gave CVE ids instead of products, rank the CVEs with `get_vulnerability`.
