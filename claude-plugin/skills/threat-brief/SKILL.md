---
name: threat-brief
description: Writes a cited cyber threat brief from ThreatCluster. Use when the user asks for a daily, morning or weekly security briefing, what is new in cyber threats, what they need to know today, or wants a scheduled threat summary, including one for a country or sector.
---

1. Call the ThreatCluster connector's `daily_brief` tool once. Use `period` "24h" for a daily brief and "7d" for a weekly one. Pass `country` (ISO-2 code) or `sector` if the user named one. They narrow the ransomware section only.
2. Call `get_threat` on the 2 or 3 stories that most deserve detail. Do not fetch every story.
3. If the user named a sector, country or vendor that the top stories do not cover, call `search_threats` for it once. Put synonyms in `alternatives`.
4. Write the brief in under 350 words, in this order. Leave out any section with nothing in it.

```
Top stories: 3 to 5 bullets, one line each, with why it matters
Exploited vulnerabilities: CVE, product, date added to CISA KEV
Ransomware: number of listings, most active groups, notable listings
Your watches: new items on the topics this account watches
Early warnings: single-source reports, labelled as unconfirmed
```

Rules:
- Every line links to the `url` from the tool result.
- Leak-site listings are claims by the groups, not confirmed breaches. Say so once.
- If a period is quiet, say it is quiet. Do not pad it with older stories.
- For a scheduled brief, run these same steps each time and lead with what changed since the last one.
