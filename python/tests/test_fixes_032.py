"""0.3.2: ransomware_trends compares complete weeks only, CVEs without a v3
score fall back to CVSS v4, and the leak-site tally follows the filters.
Mirrored in node/tests/fixes.test.mjs."""
import asyncio
from datetime import datetime, timezone

from threatcluster_mcp.client import ThreatClusterClient
from threatcluster_mcp.tools import Shaper, ToolRunner, cvss_of, week_monday


class _Client(ThreatClusterClient):
    def __init__(self, bodies):
        super().__init__("tc_live_" + "x" * 24, base="https://api.test/api/public/v1", site="https://site.test")
        self.bodies = bodies
        self.calls: list[tuple[str, dict]] = []

    async def get(self, path, params=None):
        self.calls.append((path, {k: v for k, v in (params or {}).items() if v is not None}))
        return self.bodies.get(path, {}), 1

    async def send(self, method, path, params=None, body=None):
        self.calls.append((f"{method} {path}", body or {}))
        return self.bodies.get(f"{method} {path}", {}), 1


# 7 entries for weeks=6: a partial leading week, five complete weeks, then the current week.
WEEKLY = [{"week": w, "count": n} for w, n in (("2026-10-26", 1), ("2026-11-02", 10), ("2026-11-09", 10), ("2026-11-16", 10),
                                              ("2026-11-23", 10), ("2026-11-30", 20), ("2026-12-07", 99))]


def _trends(now: datetime, weekly=WEEKLY, weeks: int = 6) -> dict:
    runner = ToolRunner(_Client({"/darkweb/trends": {"victims_weekly": weekly}}))
    runner.now = lambda: now
    return asyncio.run(runner.run("ransomware_trends", {"weeks": weeks, "top_groups": 5}))


def test_week_monday_is_the_utc_monday():
    assert week_monday(datetime(2026, 12, 7, 0, 0, tzinfo=timezone.utc)) == "2026-12-07"
    assert week_monday(datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)) == "2026-12-07"
    assert week_monday(datetime(2026, 12, 13, 23, 59, tzinfo=timezone.utc)) == "2026-12-07"
    assert week_monday(datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc)) == "2026-12-14"


def test_trends_drops_the_current_week_and_the_leading_extra():
    out = _trends(datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc))
    assert out["latest_week_partial"] is True
    # complete weeks 10,10 | 10,10,20 -> (40 - 20) / 20
    assert out["change_pct_second_half_vs_first"] == 100
    assert [w["week"] for w in out["victims_weekly"]] == [w["week"] for w in WEEKLY]  # as returned
    assert "complete weeks only" in out["note"]


def test_trends_keeps_the_last_week_once_it_is_over():
    out = _trends(datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc))
    assert out["latest_week_partial"] is False
    # 10,10,10 | 10,20,99 -> (129 - 30) / 30
    assert out["change_pct_second_half_vs_first"] == 330


def test_trends_without_extra_weeks_drops_only_the_current_one():
    out = _trends(datetime(2026, 12, 9, tzinfo=timezone.utc), weekly=WEEKLY[1:], weeks=6)
    assert out["latest_week_partial"] is True and out["change_pct_second_half_vs_first"] == 100


def test_trends_empty():
    out = _trends(datetime(2026, 12, 9, tzinfo=timezone.utc), weekly=[])
    assert out["latest_week_partial"] is False and out["change_pct_second_half_vs_first"] is None


V4_ONLY = {"cve_id": "CVE-2026-58073", "cvss_v3_score": None, "cvss_v3_severity": None, "cvss_v3_vector": None,
           "cvss_v4_score": "9.5", "cvss_v4_severity": "CRITICAL",
           "cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}


def test_cvss_falls_back_to_v4_as_a_number():
    block, vector = cvss_of(V4_ONLY)
    assert block == {"score": 9.5, "severity": "CRITICAL", "version": "4.0"} and vector.startswith("CVSS:4.0/")
    assert cvss_of({"cvss_v3_score": 9.8, "cvss_v3_severity": "CRITICAL", "cvss_v4_score": "9.3"})[0] == \
        {"score": 9.8, "severity": "CRITICAL", "version": "3.x"}
    assert cvss_of({})[0] == {"score": None, "severity": None, "version": None}
    assert cvss_of({"cvss_v4_score": "n/a"})[0]["score"] == "n/a"  # not a number: left as sent


def test_get_vulnerability_uses_v4_when_v3_is_missing():
    c = _Client({"/vulnerabilities/CVE-2026-58073": V4_ONLY})
    out = asyncio.run(ToolRunner(c).run("get_vulnerability", {"cve_id": "CVE-2026-58073"}))
    assert out["cvss"] == {"score": 9.5, "severity": "CRITICAL", "version": "4.0", "vector": V4_ONLY["cvss_v4_vector"]}
    brief = Shaper("https://site.test").cve(V4_ONLY, full=False)
    assert brief["cvss"] == {"score": 9.5, "severity": "CRITICAL", "version": "4.0"}


def test_cve_alert_preview_examples_use_v4():
    c = _Client({"POST /cve-alerts/r1/test": {"preview_window_days": 30, "match_count": 1, "matches": [V4_ONLY]}})
    out, _ = asyncio.run(ToolRunner(c)._preview("/cve-alerts", "r1", "cves"))
    ex = out["examples"][0]
    assert ex["cvss"] == 9.5 and ex["cvss_version"] == "4.0"


FACETS = "/darkweb/ransomware/victims/facets"


def _leak(args: dict) -> tuple[dict, dict]:
    c = _Client({"/darkweb/ransomware/victims": {"victims": []}, FACETS: {"groups": [{"value": "akira", "count": 4}]}})
    out = asyncio.run(ToolRunner(c).run("leak_site_victims", {"days": 7, "limit": 10, **args}))
    return out, next(p for path, p in c.calls if path == FACETS)


def test_leak_site_tally_takes_the_filters():
    out, params = _leak({"group": "akira", "country": "us", "sector": "Healthcare", "victim": "acme"})
    assert params == {"days": 7, "group": "akira", "country": "US", "sector": "Healthcare"}  # never the victim filter
    assert out["window_total_listings"] == 4
    assert "matches the group, country and sector filters" in out["note"]


def test_leak_site_tally_unfiltered_by_default():
    _, params = _leak({})
    assert params == {"days": 7}


def _brief(args: dict) -> dict:
    c = _Client({FACETS: {"groups": [{"value": "akira", "count": 4}]}})
    out = asyncio.run(ToolRunner(c).run("daily_brief", {"period": "24h", "include_watch_feed": False, **args}))
    assert out["ransomware"]["listings_in_period"] == 4
    return next(p for path, p in c.calls if path == FACETS)


def test_daily_brief_tally_takes_the_filters():
    assert _brief({"country": "de", "sector": "Healthcare"}) == {"days": 1, "country": "DE", "sector": "Healthcare"}
    assert _brief({}) == {"days": 1}
