---
name: ransomware-group
description: Profiles a ransomware or extortion group using ThreatCluster. Covers whether it is active, who it has listed lately, its tools and techniques, and its trend. Use when the user names a group such as Qilin or Akira, asks who is behind an attack wave, or asks which groups are most active.
---

1. Call the ThreatCluster connector's `ransomware_group` tool with the group name and `victims` set to 10.
2. If no group is found, call `lookup_entity` with the name. Some actors have no leak site.
3. Call `related_entities` with the name and `related_types` ["mitre_attack", "malware", "cve"] for the techniques, malware and vulnerabilities reported with it.
4. Call `search_threats` once with the name for recent reporting.
5. If the user asked which groups are most active, call `ransomware_trends` first. Then profile only the groups they pick.
6. Answer in this order. Leave out any section with nothing in it.

```
Status: active or not, first seen, last listing, total victims claimed
Who it lists: main sectors and countries, then the newest listings with dates
How it works: tools, malware and techniques reported with it
Vulnerabilities: CVEs reported alongside it
Recent reporting: 2 or 3 stories
```

Rules:
- A listing is a claim by the group, not a confirmed breach. Say so once.
- Tools, techniques and CVEs come from stories that mention the group. Write "reported with", not "used by", unless a story says the group used them.
- If a result carries a `notice` about a delay or a limit, tell the user what it leaves out.
- Link every fact to the `url` from the tool result.
- Do not link the user to a leak site or help them contact a group.
