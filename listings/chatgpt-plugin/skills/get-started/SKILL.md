---
name: get-started
description: Sets up ThreatCluster and shows what it can do. Use right after ThreatCluster is installed or connected, when the user asks what ThreatCluster can do, or when they want to set up watches for the vendors, products and threats they care about.
---

Show the user something useful first, then tailor it.

1. Call the ThreatCluster connector's `daily_brief` tool with `period` "7d". Do this before anything else. Do not open with `api_budget`.
2. Give the 3 to 5 stories that matter most, one line each, with the `url` from the result as a link. Say what each one affects.
3. Ask one question: which vendors, products, suppliers or sector should ThreatCluster watch for them?
4. When they answer, show the list you will add and get a yes. Then call `manage_watches` with `add`. Never add a topic they did not name or agree to.
5. Call `my_feed` and show what already matches. If nothing matches yet, say so.
6. Finish with two questions they could ask next, based on what they told you.

If the user arrived with a question of their own, answer that first and skip the tour.

Rules for every ThreatCluster answer:
- Call a tool before stating a fact about a threat. Never answer from memory.
- Link the `url` from the result next to the fact it supports. Never invent a link.
- Leak-site listings are claims by the groups, not confirmed breaches. Say so.
- Only change the account (watches, rules, feeds) when the user asks for that change.
- Call `api_budget` only if the user asks about credits or a tool says the allowance is used up.
