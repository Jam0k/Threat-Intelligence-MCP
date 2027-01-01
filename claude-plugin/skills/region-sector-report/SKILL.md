---
name: region-sector-report
description: Writes a cited threat report for one country, one industry or both, using ThreatCluster. Use when the user asks how a country or sector is being targeted, such as "threats to UK healthcare" or "ransomware in Germany", or needs a landscape summary for a board, client or article.
---

1. Get the country, the sector and the period. Use the longest window the account allows if the user gave no period, and state it.
2. Call the ThreatCluster connector's `leak_site_victims` tool once with `country` (ISO-2 code), `sector` or both, and `limit` 25. Take counts from the tally, not from the sample of listings.
3. If a sector was named, call `ransomware_trends` with that `sector` for the weekly direction. It has no country filter, so say the trend is worldwide.
4. Call `search_threats` for the country and for the sector. Put other spellings in `alternatives`, such as "United Kingdom" and "British".
5. Call `get_threat` on the 2 or 3 stories that matter most.
6. Write the report in under 500 words, in this order. Leave out any section with nothing in it.

```
Summary: 3 lines
Ransomware listings: count, most active groups, most listed sectors or countries, notable listings
Incidents: the stories that matter, with dates
Actors and methods: who and what the stories name
What to watch: up to 3 points, each tied to a fact above
```

Rules:
- Leak-site listings are claims by the groups, not confirmed breaches. Say so once.
- A story can mention a country without that country being the victim. Read the story before counting it.
- Do not compare with an earlier period unless a tool returned that period.
- If a result carries a `notice` about a delay or a limit, tell the user what it leaves out.
- Link every fact to the `url` from the tool result.
