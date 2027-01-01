"""0.3.4: terms of one search stage run together (capped), results and credits stay
as they were, and time_filter is accepted where a tool takes days.
Mirrored in node/tests/parallel.test.mjs."""
import asyncio

import httpx
import pytest

from threatcluster_mcp.client import ApiError, ThreatClusterClient
from threatcluster_mcp.tools import ToolInputError, ToolRunner, validate_args, window_to_days

KEY = "tc_live_unitTESTkey_0123456789abcdef0123456789"
# The first term answers last, so order cannot come from arrival.
DELAY = {"alpha": 0.06, "beta": 0.03, "gamma": 0.01}


class _Api:
    def __init__(self, hits=None, fail=None):
        self.hits, self.fail = hits or {}, fail
        self.now = self.peak = 0
        self.terms, self.left = [], 100

    async def __call__(self, request):
        q = request.url.params
        term = q.get("keyword") or q.get("q")
        self.terms.append(term)
        self.now += 1
        self.peak = max(self.peak, self.now)
        self.left -= 1
        left = self.left
        await asyncio.sleep(DELAY.get(term, 0.02))
        self.now -= 1
        h = {"X-Request-Cost": "1", "X-RateLimit-Limit": "100", "X-RateLimit-Remaining": str(left)}
        if term == self.fail:
            return httpx.Response(500, json={"detail": "boom"}, headers=h)
        rows = [{"cluster_id": c, "title": c, "threat_score": 50} for c in self.hits.get(term, [])]
        return httpx.Response(200, headers=h, json={"threats": rows, "clusters": rows, "entities": [], "dark_web": [],
                                                    "time_filter": q.get("time_filter"), "lookback_days": 7})


def _run(api, tool, args):
    async def go():
        client = ThreatClusterClient(KEY, base="https://api.test/api/public/v1", transport=httpx.MockTransport(api))
        return await ToolRunner(client).run(tool, args)
    return asyncio.run(go())


def test_terms_run_together_and_keep_their_order():
    api = _Api({"alpha": ["a1"], "beta": ["b1"], "gamma": ["g1"]})
    out = _run(api, "search_threats", {"query": "alpha", "alternatives": ["beta", "gamma"], "days": 7})
    assert api.peak == 3
    assert out["terms_searched"] == ["alpha", "beta", "gamma"]
    assert [c["cluster_id"] for c in out["clusters"]] == ["a1", "b1", "g1"]
    assert out["api_calls"] == out["cost"] == 3
    assert out["budget"]["remaining"] == 97


def test_never_more_than_three_at_once_and_the_call_cap_holds():
    api = _Api()
    alts = [f"term{i}" for i in range(8)]
    out = _run(api, "search_threats", {"query": "alpha", "alternatives": alts, "days": 7})
    assert api.peak == 3
    assert out["api_calls"] == len(api.terms) == 8


def test_a_failed_term_raises_and_stops_later_batches():
    api = _Api(fail="beta")
    with pytest.raises(ApiError):
        _run(api, "search_threats", {"query": "alpha", "alternatives": ["beta", "gamma", "late"], "days": 7})
    assert "late" not in api.terms


def test_search_everything_words_run_together():
    api = _Api()
    out = _run(api, "search_everything", {"query": "alpha beta gamma"})
    assert api.peak == 3 and out["cost"] == 4


@pytest.mark.parametrize("value,days", [("7d", 7), ("24h", 1), ("1h", 1), ("48h", 2), (" 30D ", 30), (14, 14), ("soon", "soon")])
def test_window_to_days(value, days):
    assert window_to_days(value) == days


def test_time_filter_works_where_a_tool_takes_days():
    schema = {"properties": {"days": {"type": "integer", "minimum": 1, "maximum": 90, "default": 7}}}
    alias = {"time_filter": "days"}
    assert validate_args(schema, {"time_filter": "24h"}, alias) == {"days": 1}
    assert validate_args(schema, {"time_filter": "24h", "days": 30}, alias) == {"days": 30}
    with pytest.raises(ToolInputError):
        validate_args(schema, {"time_filter": "soon"}, alias)
