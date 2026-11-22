"""0.2.8: the API's additive `notice` (a tier clamp, the free field strip or the
24-hour delay, a trial that started with the call, the checkout link once the
trial is spent) reaches the tool result instead of stopping at the client."""
import asyncio

from threatcluster_mcp.client import ThreatClusterClient
from threatcluster_mcp.tools import ToolRunner, merge_notices

NOTICE = {"code": "tier_clamped", "message": "Free returns the listing fields only. Free data is delayed 24 hours; Starter is real-time.",
          "trial_started": True, "trial_ends": "2026-11-29T00:00:00+00:00"}


class _Client(ThreatClusterClient):
    def __init__(self, bodies):
        super().__init__("tc_live_" + "x" * 24, base="https://api.test/api/public/v1", site="https://site.test")
        self.bodies = bodies

    async def get(self, path, params=None):
        return self.bodies.get(path, {}), 1


def test_leak_site_victims_passes_the_notice_through():
    c = _Client({"/darkweb/ransomware/victims": {"victims": [{"id": "1", "name": "Acme", "group": "akira"}], "notice": NOTICE},
                 "/darkweb/ransomware/victims/facets": {"groups": [{"value": "akira", "count": 1}]}})
    out = asyncio.run(ToolRunner(c).run("leak_site_victims", {"days": 7}))
    assert out["notice"]["trial_started"] is True and "delayed 24 hours" in out["notice"]["message"]
    assert "get" not in vars(c)


def test_no_notice_no_field():
    out = asyncio.run(ToolRunner(_Client({"/threats": {"threats": []}})).run("newest_threats", {}))
    assert "notice" not in out


def test_distinct_notices_merge():
    m = merge_notices([{"code": "tier_clamped", "message": "A.", "upgrade_url": "u"},
                       {"message": "B.", "checkout_url": "https://threatcluster.io/upgrade/starter", "trial_started": True}])
    assert m["message"] == "A. B." and m["upgrade_url"] == "u" and m["trial_started"] is True
