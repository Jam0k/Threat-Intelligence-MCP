# ThreatCluster for Claude

ThreatCluster turns cyber security reporting from 30,000+ sources into one story per incident. This plugin connects Claude to that data and adds five skills that know how to use it. Every answer links back to its source.

## Skills

- **Get started** shows this week's biggest stories and sets up watches for the vendors and products you use.
- **Threat brief** writes a daily or weekly briefing. You can narrow it to a country or sector.
- **Supplier check** looks for companies on ransomware leak sites and in breach reporting.
- **CVE triage** ranks vulnerabilities by known exploitation, so you know what to patch first.
- **Indicator check** looks up IP addresses, domains, URLs and file hashes in threat reporting.

## Try asking

- What do I need to know in cyber security this week?
- Are any of these suppliers on a ransomware leak site?
- Which of these CVEs should we patch first?

## Set up

In Claude Code, run `/plugin install threatcluster --marketplace Jam0k/Threat-Intelligence-MCP`.

Connect ThreatCluster when Claude asks. You sign in with your ThreatCluster account, or create one.

Leak-site listings are claims made by ransomware groups. They are not confirmed breaches.

[Help](https://threatcluster.io/contact) · [Privacy](https://threatcluster.io/privacy)
