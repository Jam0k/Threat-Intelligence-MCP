---
name: supplier-check
description: Checks whether named companies, suppliers, vendors or customers appear on ransomware leak sites or in breach reporting, using ThreatCluster. Use when the user asks if a company has been breached, hacked or listed by a ransomware group, or wants a third-party or supply chain risk check.
---

1. Collect the company names. Ask for the website domain if a name is short or common, because matching is by text and "Delta" matches many companies.
2. Call the ThreatCluster connector's `watch_hits` tool once with every name and domain together, up to 10 per call.
3. If `watch_hits` is not available on this account, say so in one line. Then call `leak_site_victims` with `victim` set to one name at a time. That covers a recent window only, so state the window you searched.
4. Call `search_threats` once for breach reporting. Use the first name as `query` and up to 5 others as `alternatives`. Repeat for longer lists.
5. For each possible match, compare the country, sector and domain with the company the user means. Call it a possible match if you cannot tell.
6. Answer with a table, then one line on what to do next.

```
| Company | Leak-site listing | Group and date | Other reporting | Confidence it is the same company |
```

Rules:
- A listing is a claim by the group, not a confirmed breach. Never write that a company was breached on a listing alone.
- If a result carries a `notice` about a delay or a limit, tell the user what it leaves out, such as listings from the last few days.
- "Nothing found" means nothing in the window searched. It does not mean the company is safe.
- Link every match to the `url` from the tool result.
