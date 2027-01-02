"""A batch lookup stopped by a rate limit keeps the answers it already has.
Mirrored in node/tests/batch.test.mjs."""
import asyncio

import httpx
import pytest

from threatcluster_mcp.client import ApiError, ThreatClusterClient
from threatcluster_mcp.tools import ToolRunner

KEY = "tc_live_unitTESTkey_0123456789abcdef0123456789"


def _run(tool, args, allowed, status=429):
    calls = []

    def api(request):
        calls.append(str(request.url))
        if len(calls) > allowed:
            return httpx.Response(status, json={"detail": {"error": "rate_limit_exceeded", "message": "slow down"}},
                                  headers={"Retry-After": "31"})
        return httpx.Response(200, json={"cve_id": request.url.path.rsplit("/", 1)[-1], "clusters": [], "count": 0},
                              headers={"X-Request-Cost": "1"})

    async def go():
        client = ThreatClusterClient(KEY, base="https://api.test/api/public/v1", transport=httpx.MockTransport(api))
        return await ToolRunner(client).run(tool, args)
    return asyncio.run(go())


CASES = [("lookup_ioc", "indicators", ["1.1.1.1", "2.2.2.2", "3.3.3.3"], "checked"),
         ("get_vulnerability", "cve_ids", ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"], "count")]


@pytest.mark.parametrize("tool,arg,items,count", CASES)
def test_results_before_the_limit_are_kept(tool, arg, items, count):
    out = _run(tool, {arg: items}, allowed=2)
    assert out[count] == 2
    assert out["not_checked"] == items[2:]
    assert "in 31 seconds" in out["stopped"]


@pytest.mark.parametrize("tool,arg,items,count", CASES)
def test_nothing_looked_up_is_still_an_error(tool, arg, items, count):
    with pytest.raises(ApiError) as e:
        _run(tool, {arg: items}, allowed=0)
    assert e.value.status == 429


@pytest.mark.parametrize("tool,arg,items,count", CASES)
def test_other_failures_are_still_errors_and_full_runs_say_nothing(tool, arg, items, count):
    with pytest.raises(ApiError):
        _run(tool, {arg: items}, allowed=2, status=500)
    out = _run(tool, {arg: items}, allowed=9)
    assert out[count] == 3 and "not_checked" not in out and "stopped" not in out
