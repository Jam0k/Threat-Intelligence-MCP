"""Tool spec loading, argument validation and result shaping.

The spec (``tools.json``) is the single source of truth shared with the npm
package; this module only turns validated arguments into API calls and API
rows into compact, citable results. The shaping here is mirrored line for
line in ``node/src/tools.ts`` — the replay tests assert both produce the same
JSON for the same recorded API responses.
"""
from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timedelta, timezone
from importlib import resources
from typing import Any, Optional
from urllib.parse import quote

from .client import ApiError, ThreatClusterClient, now_iso

# ---------------------------------------------------------------------------
# Spec
# ---------------------------------------------------------------------------
_SPEC: Optional[dict] = None


def load_spec() -> dict:
    global _SPEC
    if _SPEC is None:
        with resources.files(__package__).joinpath("tools.json").open("r", encoding="utf-8") as f:
            _SPEC = json.load(f)
    return _SPEC


def tool_specs() -> list[dict]:
    return list(load_spec()["tools"])


def tool_spec(name: str) -> Optional[dict]:
    for t in load_spec()["tools"]:
        if t["name"] == name:
            return t
    return None


def prompt_specs() -> list[dict]:
    return list(load_spec()["prompts"])


# ---------------------------------------------------------------------------
# Argument validation (deliberately hand-rolled: same messages as the node
# package, no jsonschema dependency, stricter than draft-7 defaults because
# additionalProperties is always false in the spec)
# ---------------------------------------------------------------------------

def compact_attack_flow(body: Any) -> dict:
    """The attack flow as ordered steps an agent can quote: ATT&CK technique, what happened,
    the outlets that report it and up to 3 D3FEND countermeasures. Edges become "next" ids."""
    flow = (body or {}).get("flow") if isinstance(body, dict) else None
    flow = flow if isinstance(flow, dict) else {}
    nxt: dict[str, list] = {}
    for e in flow.get("edges") or []:
        if isinstance(e, dict) and e.get("source") and e.get("target"):
            nxt.setdefault(str(e["source"]), []).append(str(e["target"]))
    steps = []
    for n in flow.get("nodes") or []:
        if not isinstance(n, dict):
            continue
        step = {k: n.get(k) for k in ("id", "label", "type", "tactic", "technique", "evidence") if n.get(k)}
        if n.get("sources"):
            step["reported_by"] = n["sources"]
        cms = [c for c in (n.get("countermeasures") or []) if isinstance(c, dict)]
        if cms:
            step["countermeasures"] = [{k: c.get(k) for k in ("id", "label", "tactic") if c.get(k)} for c in cms[:3]]
        if nxt.get(str(n.get("id"))):
            step["next"] = nxt[str(n.get("id"))]
        steps.append(step)
    out: dict[str, Any] = {"steps": steps}
    if flow.get("confidence"):
        out["confidence"] = flow["confidence"]
    return out

class ToolInputError(ValueError):
    pass


def _check(name: str, ps: dict, v: Any) -> Any:
    t = ps.get("type")
    if t == "string":
        if not isinstance(v, str):
            raise ToolInputError(f"argument '{name}' must be a string")
        if "enum" in ps and v not in ps["enum"]:
            raise ToolInputError(f"argument '{name}' must be one of: {', '.join(ps['enum'])}")
        lo, hi = ps.get("minLength"), ps.get("maxLength")
        if (lo is not None and len(v) < lo) or (hi is not None and len(v) > hi):
            raise ToolInputError(f"argument '{name}' must be between {lo or 0} and {hi if hi is not None else 'unlimited'} characters")
        if "pattern" in ps and re.search(ps["pattern"], v) is None:
            raise ToolInputError(f"argument '{name}' does not match the expected format ({ps.get('description') or ps['pattern']})")
        return v
    if t == "integer":
        if isinstance(v, bool) or not isinstance(v, int):
            if isinstance(v, float) and v.is_integer():
                v = int(v)
            else:
                raise ToolInputError(f"argument '{name}' must be an integer")
        # Out of range is clamped, not refused (4 Dec 2026): agents ask for limit=15 on a tool
        # capped at 10 and got an error instead of the 10 results they could have had.
        lo, hi = ps.get("minimum"), ps.get("maximum")
        if lo is not None and v < lo:
            v = lo
        if hi is not None and v > hi:
            v = hi
        return v
    if t == "boolean":
        if not isinstance(v, bool):
            raise ToolInputError(f"argument '{name}' must be true or false")
        return v
    if t == "array":
        if isinstance(v, str):
            # "a, b c" for a list of strings: agents often send one string.
            v = split_list(v) if (ps.get("items") or {}).get("type") == "string" else v
        if not isinstance(v, list):
            raise ToolInputError(f"argument '{name}' must be a list")
        mn = ps.get("minItems")
        if mn is not None and len(v) < mn:
            raise ToolInputError(f"argument '{name}' must be a list of at least {mn} items")
        mx = ps.get("maxItems")
        if mx is not None and len(v) > mx:
            raise ToolInputError(f"argument '{name}' must be a list of at most {mx} items")
        items = ps.get("items")
        return [_check(f"{name}[{i}]", items, x) for i, x in enumerate(v)] if items else list(v)
    return v


_TOKEN_RE = re.compile(r"^(?:cve-\d{4}-\d+|[0-9a-f]{32,128}|\S*[.:\[\]]\S*)$", re.I)


def split_list(v: str) -> list[str]:
    """One string sent for a list. Commas, semicolons and newlines always
    separate; spaces separate only when every piece looks like an indicator or
    a CVE id ("1.2.3.4 evil[.]com"), so "Palo Alto, Okta" stays two topics."""
    parts = [x.strip() for x in re.split(r"[,;\n]+", v) if x.strip()]
    out: list[str] = []
    for p in parts:
        toks = p.split()
        out.extend(toks if len(toks) > 1 and all(_TOKEN_RE.match(t) for t in toks) else [p])
    return out


_WINDOW_RE = re.compile(r"\s*(\d{1,4})\s*([hd])\s*", re.I)


def window_to_days(v: Any) -> Any:
    """'7d' -> 7 and '24h' -> 1, for agents that send a tool which takes ``days``
    the time_filter other tools take. Anything else is left for the type check."""
    m = _WINDOW_RE.fullmatch(v) if isinstance(v, str) else None
    if not m:
        return v
    n = int(m.group(1))
    return n if m.group(2).lower() == "d" else max(1, -(-n // 24))


def validate_args(schema: dict, args: Any, aliases: Optional[dict] = None) -> dict:
    """Validate ``args`` against a tool's inputSchema and fill defaults.
    Raises :class:`ToolInputError` with an agent-readable message.

    ``aliases`` (the tool's ``arg_aliases`` in tools.json) renames argument
    names agents commonly guess: in Nov 2026 about 1 failed call in 15 was an
    agent sending ``cluster_id`` to get_threat or ``query`` to lookup_entity.
    An alias never overrides the real argument when both are sent."""
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ToolInputError("arguments must be an object")
    props: dict = schema.get("properties") or {}
    if aliases:
        args = dict(args)
        for alias, real in aliases.items():
            if alias in args and alias not in props:
                v = args.pop(alias)
                if real and real in props and args.get(real) is None:
                    args[real] = window_to_days(v) if real == "days" else v
    for k in args:
        if k not in props:
            raise ToolInputError(f"unknown argument '{k}'")
    for k in schema.get("required") or []:
        if args.get(k) is None:
            raise ToolInputError(f"missing required argument '{k}'")
    out: dict[str, Any] = {}
    for k, ps in props.items():
        if k in args and args[k] is not None:
            out[k] = _check(k, ps, args[k])
        elif "default" in ps:
            out[k] = ps["default"]
    return out


def rate_limited(e: ApiError, left: list[str]) -> dict[str, Any]:
    """What a batch lookup adds when a rate limit stops it part way: the results so far are kept."""
    wait = f" in {e.retry_after} seconds" if e.retry_after is not None else " later"
    return {"not_checked": left, "stopped": f"Rate limit reached. Look up the not_checked items again{wait}; they have no result yet."}


async def gather_in_order(budget: Any, fn: Any, items: list) -> list:
    """``fn`` over ``items``, SEARCH_PARALLEL at a time, results in item order.
    A failure is raised once its batch has finished, and no later batch starts."""
    out: list = []
    for i in range(0, len(items), SEARCH_PARALLEL):
        budget.batch_low = None
        batch = await asyncio.gather(*(fn(x) for x in items[i:i + SEARCH_PARALLEL]), return_exceptions=True)
        budget.settle_batch()
        for r in batch:
            if isinstance(r, BaseException):
                raise r
        out.extend(batch)
    return out


# ---------------------------------------------------------------------------
# Shaping helpers (mirrored in node/src/tools.ts)
# ---------------------------------------------------------------------------
STOP_WORDS = {"the", "a", "an", "of", "in", "on", "for", "to", "and", "or", "with", "by", "from", "at", "is", "are",
              "was", "were", "be", "about", "into", "recent", "recently", "latest", "new", "attack", "attacks",
              "incident", "incidents", "threat", "threats"}
_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]+")
PRIMARY_ENTITY_TYPES = ["apt_group", "ransomware_group", "malware", "tool", "campaign", "cve", "company", "platform",
                        "country", "industry", "attack_type", "mitre_attack"]
INDICATOR_TYPES = {"ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "btc", "eth", "xmr"}
MAX_SEARCH_CALLS = 8
# Terms of one search stage are independent, so they are fetched together. Kept
# small: one search must not take a handful of API connections at once.
SEARCH_PARALLEL = 3
# A stage is good enough to stop laddering at this many hits (search_threats
# uses the same number for its phrase -> all words -> any word walk).
ENOUGH_HITS = 3
# Words fanned out per search_everything call; caps the credit cost of a
# long query the way MAX_SEARCH_CALLS caps search_threats.
MAX_SEARCH_WORDS = 4
# search_everything sums three buckets (clusters + entities + dark web), so the
# search_threats threshold of 3 is far too easy to clear: in production
# "Qilin ransomware group" matched 2 clusters + 1 entity + 0 victims, cleared
# the bar at exactly 3, and never fanned out -- while "Qilin" alone returns
# 5/5/5. A stage now has to be BOTH wide enough and spread across more than one
# bucket, otherwise a couple of literal title matches masquerade as a good answer.
ENOUGH_HITS_EVERYTHING = 8
MIN_BUCKETS_EVERYTHING = 2
MAX_BATCH_CVES = 20
MAX_BATCH_IOCS = 25
TIME_FILTER_DAYS = {"24h": 1, "7d": 7, "14d": 14, "30d": 30, "90d": 90}


def trunc(s: Any, n: int) -> Optional[str]:
    if s is None:
        return None
    s = str(s)
    return s if len(s) <= n else s[:n].rstrip() + "…"


_SCORE_RE = re.compile(r"-?[0-9]+(\.[0-9]+)?")


def score_num(v: Any) -> Any:
    """A CVSS score as a number: the API sends v3 as a number and v4 as a string ("9.5")."""
    if isinstance(v, str) and _SCORE_RE.fullmatch(v):
        return float(v)
    return v


def cvss_of(c: dict) -> tuple[dict, Any]:
    """The CVSS block and its vector: v3 when the CVE has a v3 score, else v4 when it has one."""
    if c.get("cvss_v3_score") is None and c.get("cvss_v4_score") is not None:
        return {"score": score_num(c.get("cvss_v4_score")), "severity": c.get("cvss_v4_severity"),
                "version": "4.0"}, c.get("cvss_v4_vector")
    return {"score": score_num(c.get("cvss_v3_score")), "severity": c.get("cvss_v3_severity"),
            "version": "3.x" if c.get("cvss_v3_score") is not None else None}, c.get("cvss_v3_vector")


def week_monday(now: datetime) -> str:
    """The Monday (YYYY-MM-DD) of the UTC week that contains ``now``."""
    d = now.astimezone(timezone.utc).date()
    return (d - timedelta(days=d.weekday())).isoformat()


def date_only(v: Any) -> Optional[str]:
    if v is None or v == "":
        return None
    return str(v)[:10]


def short_id(cluster_id: Any) -> str:
    return str(cluster_id or "").replace("-", "")[-8:]


def words_of(query: str) -> list[str]:
    return [w for w in _WORD_RE.findall(query) if w.lower() not in STOP_WORDS]


def days_to_time_filter(days: Optional[int]) -> str:
    """Map a day count onto the nearest backend time_filter that is >= it.

    Previously anything over 7 became "30d", so days=90 searched 30 days and
    reported window_searched="30d" with no indication the request had been
    narrowed. The backend allowlists 14d/30d/90d and applies its own per-tier
    clamp, so send the real window and let the server decide.
    """
    if days is None:
        return "7d"
    if days <= 1:
        return "24h"
    if days <= 7:
        return "7d"
    if days <= 14:
        return "14d"
    if days <= 30:
        return "30d"
    return "90d"


def normalise_entities(ents: Any) -> dict[str, list[str]]:
    """Cluster entities arrive as {type: [values]} (detail / free) or as a list
    of {entity_type, entity_value} rows. Return {type: [str values]}."""
    out: dict[str, list[str]] = {}
    if isinstance(ents, dict):
        for t, vals in ents.items():
            if not isinstance(vals, list):
                continue
            out[t] = [str(v.get("value") or v.get("entity_value") or "") if isinstance(v, dict) else str(v) for v in vals]
    elif isinstance(ents, list):
        for row in ents:
            if isinstance(row, dict) and row.get("entity_type"):
                out.setdefault(str(row["entity_type"]), []).append(str(row.get("entity_value") or row.get("value") or ""))
    return {t: [v for v in vals if v] for t, vals in out.items() if vals}


# Every link an agent cites carries this, so visits from agent answers are
# attributable (it was hosted-only until Dec 2026).
LINK_TAG = "?utm_source=mcp&utm_medium=agent"


class Shaper:
    def __init__(self, site: str) -> None:
        self.site = site.rstrip("/")

    # -- urls --------------------------------------------------------------
    def cluster_url(self, c: dict) -> str:
        ident = c.get("slug") or c.get("short_id") or short_id(c.get("cluster_id"))
        return f"{self.site}/cluster/{ident}{LINK_TAG}"

    def entity_url(self, etype: str, value: str) -> str:
        return f"{self.site}/entities/{str(etype).replace('_', '-')}/{quote(str(value), safe='')}{LINK_TAG}"

    def group_url(self, group: str) -> str:
        return f"{self.site}/dark-web/group/{quote(str(group), safe='')}{LINK_TAG}"

    def victim_url(self, v: dict) -> str:
        if v.get("id"):
            return f"{self.site}/dark-web/victim/{quote(str(v['id']), safe='')}{LINK_TAG}"
        return self.group_url(str(v.get("group") or ""))

    def cve_url(self, cve_id: str) -> str:
        return f"{self.site}/entities/cve/{quote(str(cve_id).upper(), safe='')}{LINK_TAG}"

    # -- rows --------------------------------------------------------------
    def cluster(self, c: dict, summary_chars: int = 350) -> dict:
        ents = normalise_entities(c.get("entities"))
        return {
            "cluster_id": c.get("cluster_id"),
            "short_id": c.get("short_id") or short_id(c.get("cluster_id")),
            "title": c.get("ai_title") or c.get("title"),
            "date": date_only(c.get("date_range_latest") or c.get("updated_at") or c.get("created_at")),
            "threat_score": c.get("threat_score"),
            "article_count": c.get("article_count"),
            "summary": trunc(c.get("ai_summary"), summary_chars),
            "sources": list(c.get("sources") or [])[:5],
            "entities": {t: ents[t][:6] for t in PRIMARY_ENTITY_TYPES if ents.get(t)},
            "url": self.cluster_url(c),
        }

    def cluster_brief(self, c: dict) -> dict:
        return {
            "cluster_id": c.get("cluster_id"),
            "title": c.get("ai_title") or c.get("title"),
            "date": date_only(c.get("date_range_latest") or c.get("updated_at") or c.get("created_at")),
            "threat_score": c.get("threat_score"),
            "url": self.cluster_url(c),
        }

    def cluster_detail(self, c: dict) -> dict:
        ents = normalise_entities(c.get("entities"))
        timeline = [e for e in (c.get("timeline") or []) if isinstance(e, dict)]
        articles = [a for a in (c.get("articles") or []) if isinstance(a, dict) and not a.get("is_reference_only")]
        out: dict[str, Any] = {
            "cluster_id": c.get("cluster_id"),
            "short_id": c.get("short_id") or short_id(c.get("cluster_id")),
            "title": c.get("ai_title") or c.get("title"),
            "date": date_only(c.get("date_range_latest") or c.get("updated_at") or c.get("created_at")),
            "first_seen": date_only(c.get("date_range_earliest") or c.get("created_at")),
            "threat_score": c.get("threat_score"),
            "article_count": c.get("article_count"),
            "summary": trunc(c.get("ai_summary"), 1500),
            "analysis": trunc(c.get("enhanced_summary"), 1200) if c.get("enhanced_summary") else None,
            "keywords": list(c.get("keywords") or [])[:10],
            "sources": list(c.get("sources") or [])[:10],
            "timeline": [{
                "date": date_only(e.get("date")),
                "event": trunc(e.get("event") or e.get("description"), 200),
                "detail": trunc(e.get("detail"), 240),
                "source": e.get("source"),
                "source_url": e.get("source_url"),
            } for e in timeline[:8]],
            "timeline_truncated": bool(c.get("timeline_truncated")) or len(timeline) > 8,
            # email entities are personal identifiers; never surface them in
            # agent responses (OpenAI plugin review requirement, Nov 2026)
            "entities": {t: vals[:10] for t, vals in ents.items() if t != "email"},
            "articles": [{
                "date": date_only(a.get("pub_date")),
                "source": a.get("source"),
                "title": a.get("title"),
                "url": a.get("url"),
            } for a in articles[:8]],
            "url": self.cluster_url(c),
            "tier": c.get("tier"),
        }
        if out["analysis"] is None:
            del out["analysis"]
        return out

    def cve(self, c: dict, full: bool) -> dict:
        cvss, vector = cvss_of(c)
        out: dict[str, Any] = {
            "cve_id": c.get("cve_id"),
            "description": trunc(c.get("description"), 600 if full else 240),
            "cvss": cvss,
            "epss": {"score": c.get("epss_score"), "percentile": c.get("epss_percentile")},
            "in_kev": c.get("in_kev"),
            "kev_added_date": c.get("kev_added_date"),
            "kev_due_date": c.get("kev_due_date"),
            "ransomware_use": c.get("ransomware_use"),
            "has_exploit": c.get("has_exploit"),
            "exploit_count": c.get("exploit_count"),
            "vendors": list(c.get("affected_vendors") or [])[:10],
            "products": list(c.get("affected_products") or [])[:10],
            "published": date_only(c.get("published_date")),
            "last_modified": date_only(c.get("last_modified")),
            "url": self.cve_url(str(c.get("cve_id") or "")),
        }
        if full:
            out["affected"] = cpe_products(c.get("cpe_configurations"))
            out["first_exploit_date"] = date_only(c.get("first_exploit_date"))
            out["cvss"]["vector"] = vector
            out["cwe_ids"] = list(c.get("cwe_ids") or [])
            out["exploit_urls"] = [(e.get("url") if isinstance(e, dict) else str(e)) for e in (c.get("exploit_urls") or [])][:5]
            refs = c.get("reference_urls") or []
            out["references"] = [(r.get("url") if isinstance(r, dict) else str(r)) for r in refs][:5]
        return out

    def victim(self, v: dict) -> dict:
        return {
            "date": date_only(v.get("discovered") or v.get("first_seen")),
            "group": v.get("group") or v.get("group_name"),
            "victim": v.get("name") or v.get("victim_name"),
            "sector": v.get("sector"),
            "country": v.get("country"),
            "website": v.get("website"),
            "url": self.victim_url(v),
        }


def cpe_products(cfgs: Any) -> list[str]:
    """'vendor product (versions)' per vulnerable CPE, deduplicated, max 8."""
    out: list[str] = []
    for c in cfgs or []:
        if not isinstance(c, dict) or c.get("vulnerable") is False or not c.get("product"):
            continue
        rng = []
        if c.get("version_start"):
            rng.append((">=" if c.get("version_start_op") != "excluding" else ">") + str(c["version_start"]))
        if c.get("version_end"):
            rng.append(("<" if c.get("version_end_op") != "including" else "<=") + str(c["version_end"]))
        s = f"{c.get('vendor')} {c['product']}" + (f" ({' '.join(rng)})" if rng else "")
        if s not in out:
            out.append(s)
    return out[:8]


_DEFANG = [("hxxps://", "https://"), ("hxxp://", "http://"), ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"),
           ("[@]", "@"), ("[at]", "@"), ("[dot]", ".")]
_HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def refang(v: str) -> str:
    v = v.strip().strip("'\"<>")
    for a, b in _DEFANG:
        v = v.replace(a, b)
    return v


def guess_indicator_type(v: str) -> str:
    if _IPV4_RE.match(v):
        return "ipv4"
    if ":" in v and re.fullmatch(r"[0-9A-Fa-f:]+", v):
        return "ipv6"
    if re.fullmatch(r"[0-9A-Fa-f]+", v) and len(v) in _HASH_LEN:
        return _HASH_LEN[len(v)]
    if re.match(r"^[a-z]+://", v, re.I):
        return "url"
    if "@" in v:
        return "email"
    if re.fullmatch(r"(?i)cve-\d{4}-\d{4,}", v):
        return "cve"
    if "." in v:
        return "domain"
    return "unknown"


IOC_KEYS = ["type", "ioc_type", "value", "confidence", "reason", "context", "first_seen", "last_seen", "source", "tags"]


def compact_ioc(row: Any) -> Any:
    if not isinstance(row, dict):
        return row
    picked = {k: row[k] for k in IOC_KEYS if k in row}
    return picked or row


# ---------------------------------------------------------------------------
# Runner: one method per tool
# ---------------------------------------------------------------------------
class ToolRunner:
    def __init__(self, client: ThreatClusterClient) -> None:
        self.client = client
        self.shape = Shaper(client.site)
        # The clock ransomware_trends uses to spot the current, unfinished week; tests replace it.
        self.now = lambda: datetime.now(timezone.utc)

    async def run(self, name: str, args: dict) -> dict:
        fn = getattr(self, f"tool_{name}", None)
        if fn is None:
            raise ToolInputError(f"unknown tool '{name}'")
        # The API's additive `notice` (a tier clamp, the free field strip or
        # delay, a Starter trial that started with the call, the checkout
        # link once the trial is spent) used to stop here: every tool rebuilds
        # its answer from the rows. Collect each distinct notice the calls
        # returned and pass it through (22 Nov 2026).
        notices: list[dict] = []
        orig_get = self.client.get

        async def tapped(path: str, params: Optional[dict[str, Any]] = None) -> tuple[Any, int]:
            body, c = await orig_get(path, params)
            n = body.get("notice") if isinstance(body, dict) else None
            if isinstance(n, dict) and n.get("message") and all(x.get("message") != n["message"] for x in notices):
                notices.append(n)
            return body, c

        orig_send = self.client.send

        async def tapped_send(method: str, path: str, params: Optional[dict[str, Any]] = None,
                              body: Optional[dict[str, Any]] = None) -> tuple[Any, int]:
            out, c = await orig_send(method, path, params, body)
            n = out.get("notice") if isinstance(out, dict) else None
            if isinstance(n, dict) and n.get("message") and all(x.get("message") != n["message"] for x in notices):
                notices.append(n)
            return out, c

        self.client.get = tapped  # type: ignore[method-assign]
        self.client.send = tapped_send  # type: ignore[method-assign]
        try:
            data, cost = await fn(**args)
        finally:
            for attr in ("get", "send"):
                try:
                    delattr(self.client, attr)
                except AttributeError:
                    pass
        result: dict[str, Any] = {"tool": name, "as_of": now_iso(), "cost": cost, "budget": self.client.budget.brief()}
        result.update(data)
        if notices:
            result["notice"] = merge_notices(notices)
        return result

    # -- search_threats ----------------------------------------------------
    async def tool_search_threats(self, query: str, alternatives: Optional[list[str]] = None,
                                  days: Optional[int] = None, limit: int = 8):
        query = query.strip()
        alts = [a.strip() for a in (alternatives or []) if a.strip()]
        words = words_of(query)
        initial_tf = days_to_time_filter(days)
        stages: list[tuple[str, list[str], bool]] = [("phrase", [query] + alts, False)]
        if len(words) >= 2:
            stages.append(("words", words[:4], True))
        calls = 0
        cost = 0
        terms_searched: list[str] = []
        found: list[dict] = []
        matched_stage: Optional[str] = None
        window_used = initial_tf
        widened = False

        async def fetch(term: str, tf: str) -> list[dict]:
            nonlocal calls, cost, window_used, lookback_days
            calls += 1
            terms_searched.append(term)
            body, c = await self.client.get("/threats", {"keyword": term, "limit": 10, "time_filter": tf})
            cost += c
            if isinstance(body, dict) and body.get("time_filter"):
                window_used = str(body["time_filter"])
            if isinstance(body, dict) and isinstance(body.get("lookback_days"), int):
                lookback_days = body["lookback_days"]
            return [r for r in (body.get("threats") or []) if isinstance(r, dict) and r.get("cluster_id")]

        def dedupe(rows: list[dict]) -> list[dict]:
            seen: set[str] = set()
            out: list[dict] = []
            for r in rows:
                cid = str(r["cluster_id"])
                if cid not in seen:
                    seen.add(cid)
                    out.append(r)
            return out

        lookback_days: Optional[int] = None
        windows = [initial_tf] + [w for w in ("30d", "90d")
                                   if TIME_FILTER_DAYS.get(w, 0) > TIME_FILTER_DAYS.get(initial_tf, 0)]
        for wi, tf in enumerate(windows):
            found_before = len(found)
            for stage_name, terms, is_words in stages:
                if calls >= MAX_SEARCH_CALLS:
                    break
                per_term: list[list[dict]] = await gather_in_order(
                    self.client.budget, lambda term: fetch(term, tf), terms[:MAX_SEARCH_CALLS - calls])
                if not per_term:
                    continue
                if is_words:
                    ids = [set(str(r["cluster_id"]) for r in rows) for rows in per_term]
                    common = set.intersection(*ids) if ids else set()
                    all_words = dedupe([r for rows in per_term for r in rows if str(r["cluster_id"]) in common])
                    if len(all_words) > len(found):
                        found, matched_stage = all_words, "all words"
                    if len(found) >= 3:
                        break
                    any_word = dedupe([r for rows in per_term for r in rows])
                    if len(any_word) > len(found):
                        found, matched_stage = any_word, "any word"
                else:
                    rows = dedupe([r for rows in per_term for r in rows])
                    if len(rows) > len(found):
                        found, matched_stage = rows, "phrase"
                if len(found) >= 3:
                    break
            if wi > 0 and len(found) > found_before:
                widened = True
            if len(found) >= 3 or calls >= MAX_SEARCH_CALLS:
                break
            # A free key is clamped to its lookback window; widening past it
            # would only repeat the same calls (and spend the same credits).
            if lookback_days is not None and lookback_days <= TIME_FILTER_DAYS.get(tf, 7):
                break
        found.sort(key=lambda r: -(r.get("threat_score") or 0))
        return {
            "query": query,
            "alternatives": alts,
            "days": days,
            "window_searched": window_used,
            "widened_beyond_days": widened,
            "matched_stage": matched_stage if found else None,
            "terms_searched": terms_searched,
            "api_calls": calls,
            "count": min(len(found), limit),
            "clusters": [self.shape.cluster(c) for c in found[:limit]],
        }, cost

    # -- search_everything -------------------------------------------------
    async def tool_search_everything(self, query: str, days: Optional[int] = None, limit: int = 5):
        """Unified search with the same fallback ladder as search_threats.

        GET /search is a literal substring match, so a descriptive query
        ("Qilin ransomware group") matched nothing while its head word
        ("Qilin") matched 24 hits — and the empty result was indistinguishable
        from an empty corpus. Retry with progressively looser terms and report
        which stage matched.
        """
        q0 = query.strip()
        words = words_of(q0)[:MAX_SEARCH_WORDS]

        def key_of(bucket: str, row: dict) -> str:
            """Stable identity per bucket, so rows can be intersected/unioned."""
            if bucket == "clusters":
                return str(row.get("cluster_id") or row.get("short_id") or id(row))
            if bucket == "entities":
                return f"{row.get('entity_type')}\u241f{row.get('entity_value')}"
            return str(row.get("url") or f"{row.get('type')}\u241f{row.get('name')}")

        def merge(bodies: list[dict], common_only: bool) -> dict:
            """Union the buckets across per-word results; when common_only, keep
            just the rows every word returned (the 'all words' reading)."""
            out: dict = {}
            for bucket in ("clusters", "entities", "darkweb"):
                per_word = [{key_of(bucket, r): r for r in (b.get(bucket) or []) if isinstance(r, dict)}
                            for b in bodies]
                per_word = [m for m in per_word if m] if common_only else per_word
                if not per_word:
                    out[bucket] = []
                    continue
                keys = set.intersection(*(set(m) for m in per_word)) if common_only else \
                       set().union(*(set(m) for m in per_word))
                seen, rows = set(), []
                for m in per_word:
                    for k, r in m.items():
                        if k in keys and k not in seen:
                            seen.add(k)
                            rows.append(r)
                out[bucket] = rows
            for meta in ("days", "lookback_days", "total"):
                for b in bodies:
                    if b.get(meta) is not None:
                        out.setdefault(meta, b[meta])
                        break
            return out

        def size(b: dict) -> int:
            return sum(len(b.get(k) or []) for k in ("clusters", "entities", "darkweb"))

        def buckets(b: dict) -> int:
            return sum(1 for k in ("clusters", "entities", "darkweb") if (b.get(k) or []))

        def good_enough(b: dict) -> bool:
            """Stop laddering only on an answer that is wide AND not one-sided."""
            return size(b) >= ENOUGH_HITS_EVERYTHING and buckets(b) >= MIN_BUCKETS_EVERYTHING

        body: dict = {}
        cost = 0
        matched_stage = None
        best = -1

        # Stage 1: the phrase exactly as asked.
        b, c = await self.client.get("/search", {"q": q0, "limit": limit, "days": days})
        cost += c
        b = b if isinstance(b, dict) else {}
        body, matched_stage, best = b, "phrase", size(b)

        # Stages 2 and 3 fan out ONE CALL PER WORD, the way search_threats does.
        # Joining the words back into a string only re-ran the phrase (GET
        # /search is a substring match), and picking the longest word chose
        # "ransomware" over "Qilin" — 2,250 generic clusters instead of the 135
        # that matter. Intersecting per-word results keeps "all words" specific;
        # the union is the last resort.
        if not good_enough(body) and len(words) >= 2:
            per: list[dict] = []
            for wb, wc in await gather_in_order(
                    self.client.budget, lambda w: self.client.get("/search", {"q": w, "limit": limit, "days": days}),
                    [w for w in words if len(w) >= 2]):
                cost += wc
                per.append(wb if isinstance(wb, dict) else {})
            if per:
                both = merge(per, common_only=True)
                if size(both) > best:
                    body, matched_stage, best = both, "all words", size(both)
                if not good_enough(body):
                    either = merge(per, common_only=False)
                    if size(either) > best:
                        body, matched_stage, best = either, "any word", size(either)
        # email entities are personal identifiers: only return them when the
        # query itself asks for one (contains an @), never on generic searches
        entity_rows = [e for e in (body.get("entities") or [])
                       if isinstance(e, dict) and (e.get("entity_type") != "email" or "@" in q0)]
        entities = [{
            "type": e.get("entity_type"),
            "value": e.get("entity_value"),
            "cluster_count": e.get("cluster_count"),
            "article_count": e.get("article_count"),
            "url": self.shape.entity_url(str(e.get("entity_type") or ""), str(e.get("entity_value") or "")),
        } for e in entity_rows[:limit]]
        darkweb = []
        for d in (body.get("darkweb") or [])[:limit]:
            if not isinstance(d, dict):
                continue
            kind = d.get("type")
            url = (self.shape.victim_url(d) if kind == "victim"
                   else self.shape.group_url(str(d.get("name") or "")) if kind == "group"
                   else f"{self.shape.site}/dark-web")
            darkweb.append({"type": kind, "name": d.get("name"), "date": date_only(d.get("date")), "group": d.get("group"),
                            "country": d.get("country"), "sector": d.get("sector"), "url": url})
        # 15 Oct 2026: the API now understands the query itself (aliases,
        # spacing, loose CVE ids, indicators, typo correction, a word stage).
        # Pass its account through; an indicator answer (seen: false) is a
        # result, not an empty corpus.
        server = {k: body.get(k) for k in ("terms_searched", "corrected_to", "did_you_mean", "indicator") if body.get(k) is not None}
        if matched_stage == "phrase" and isinstance(body.get("matched_stage"), str):
            matched_stage = body["matched_stage"]
        return {
            "query": q0,
            "matched_stage": matched_stage,
            **server,
            "days": body.get("days") or body.get("lookback_days"),
            "total": body.get("total"),
            "clusters": [self.shape.cluster(c) for c in (body.get("clusters") or [])[:limit] if isinstance(c, dict)],
            "entities": entities,
            "darkweb": darkweb,
        }, cost

    # -- newest_threats ----------------------------------------------------
    async def tool_newest_threats(self, time_filter: str = "24h", limit: int = 10, sort_by: str = "new"):
        body, cost = await self.client.get("/threats", {"time_filter": time_filter, "limit": limit, "sort_by": sort_by})
        return {
            "time_filter": body.get("time_filter") or time_filter,
            "sort_by": sort_by,
            "count": len(body.get("threats") or []),
            "clusters": [self.shape.cluster(c, 300) for c in (body.get("threats") or [])[:limit] if isinstance(c, dict)],
        }, cost

    # -- get_threat ----------------------------------------------------------
    async def tool_get_threat(self, identifier: str, include_iocs: bool = False,
                              include_attack_flow: bool = False, include_hunt_queries: bool = False):
        # A cited URL comes back as the identifier: keep only its last path segment.
        ident = identifier.strip().split("?")[0].split("#")[0].rstrip("/")
        if "/" in ident:
            ident = ident[ident.rindex("/") + 1:]
        body, cost = await self.client.get(f"/threats/{quote(ident, safe='')}")
        out = self.shape.cluster_detail(body)
        if include_iocs:
            cid = str(body.get("cluster_id") or ident)
            iocs, c2 = await self.client.get(f"/threats/{quote(cid, safe='')}/iocs", {"format": "json"})
            cost += c2
            rows = iocs.get("iocs") if isinstance(iocs, dict) else None
            if rows is None and isinstance(iocs, list):
                rows = iocs
            rows = rows or []
            kept = [r for r in rows
                    if not (isinstance(r, dict) and (r.get("ioc_type") or r.get("type")) == "email")]
            out["iocs"] = {"count": len(kept),
                           "indicators": [compact_ioc(r) for r in kept[:50]]}
            if len(kept) < len(rows):
                out["iocs"]["note"] = ("email-type indicators are omitted from agent responses; "
                                       "retrieve them via the API IOC export")
        # Attack flow and hunting queries (Starter plan). A plan refusal or "not built yet"
        # becomes a note on that key so the rest of the record still comes back.
        cid = str(body.get("cluster_id") or ident)
        if include_attack_flow:
            try:
                flow, c3 = await self.client.get(f"/threats/{quote(cid, safe='')}/attack-flow")
                cost += c3
                out["attack_flow"] = compact_attack_flow(flow)
            except ApiError as e:
                cost += e.cost
                out["attack_flow"] = {"note": e.to_text()}
        if include_hunt_queries:
            try:
                hunt, c4 = await self.client.get(f"/threats/{quote(cid, safe='')}/hunt-queries")
                cost += c4
                out["hunt_queries"] = [{k: q.get(k) for k in ("purpose", "sigma", "kql", "spl") if q.get(k)}
                                       for q in (hunt.get("queries") or []) if isinstance(q, dict)]
            except ApiError as e:
                cost += e.cost
                out["hunt_queries"] = {"note": e.to_text()}
        return out, cost

    # -- leak_site_victims ---------------------------------------------------
    async def tool_leak_site_victims(self, days: int = 7, sector: Optional[str] = None, group: Optional[str] = None,
                                     country: Optional[str] = None, victim: Optional[str] = None, limit: int = 10):
        params = {"days": days, "limit": 100 if victim else limit, "group": group, "country": country.upper() if country else None,
                  "sector": sector, "victim": victim}
        body, cost = await self.client.get("/darkweb/ransomware/victims", params)
        rows = [v for v in (body.get("victims") or []) if isinstance(v, dict)]
        if victim:
            needle = victim.lower()
            rows = [v for v in rows if needle in f"{v.get('name') or ''} {v.get('website') or ''}".lower()]
        facet_params: dict[str, Any] = {"days": days}
        if group:
            facet_params["group"] = group
        if country:
            facet_params["country"] = country.upper()
        if sector:
            facet_params["sector"] = sector
        facets, c2 = await self.client.get("/darkweb/ransomware/victims/facets", facet_params)
        cost += c2

        def tally(key: str, n: int) -> list[dict]:
            return [{"value": f.get("value"), "count": f.get("count")} for f in (facets.get(key) or [])[:n] if isinstance(f, dict)]

        by_group = [{"group": f["value"], "count": f["count"], "url": self.shape.group_url(str(f["value"]))} for f in tally("groups", 12)]
        window_total = sum(int(f.get("count") or 0) for f in (facets.get("groups") or []) if isinstance(f, dict))
        filters = {k: v for k, v in {"sector": sector, "group": group, "country": country.upper() if country else None,
                                     "victim": victim}.items() if v}
        return {
            "days": body.get("lookback_days") if body.get("lookback_days") and int(body["lookback_days"]) < days else days,
            "filters": filters,
            "window_total_listings": window_total,
            "by_group": by_group,
            "by_sector": tally("sectors", 10),
            "by_country": tally("countries", 8),
            "listings_count": min(len(rows), limit),
            "listings": [self.shape.victim(v) for v in rows[:limit]],
            "note": ("Listings are claims by the groups, not confirmed breaches. The tally covers every listing in the window "
                     "that matches the group, country and sector filters (the victim filter applies to the listings only); "
                     "the listings are the newest that match all the filters."),
        }, cost

    # -- lookup_entity ---------------------------------------------------------
    async def tool_lookup_entity(self, name: str, entity_type: Optional[str] = None):
        name = name.strip()
        body, cost = await self.client.get("/entities/search", {"q": name, "entity_type": entity_type, "limit": 5})
        hits = [h for h in (body.get("entities") or []) if isinstance(h, dict) and h.get("entity_value")]
        if not hits:
            return {"found": False, "name": name, "entity_type": entity_type,
                    "message": f"no entity in the corpus matches '{name}'" + (f" of type {entity_type}" if entity_type else "")}, cost
        top = hits[0]
        etype = str(top.get("entity_type") or entity_type or "")
        evalue = str(top["entity_value"])
        detail, c2 = await self.client.get(f"/entities/{quote(etype, safe='')}/{quote(evalue, safe='')}")
        cost += c2
        ent = detail.get("entity") if isinstance(detail.get("entity"), dict) else {}
        co = normalise_entities(detail.get("co_entities"))
        return {
            "found": True,
            "entity": {
                "type": etype,
                "value": ent.get("entity_value") or evalue,
                "mentions": ent.get("frequency") if ent.get("frequency") is not None else top.get("article_count"),
                "cluster_count": top.get("cluster_count"),
                "article_count": top.get("article_count"),
                "first_seen": date_only(ent.get("first_seen")),
                "last_seen": date_only(ent.get("last_seen")),
                "url": self.shape.entity_url(etype, ent.get("entity_value") or evalue),
            },
            "aliases": list(detail.get("aliases") or [])[:10],
            "recent_clusters": [self.shape.cluster_brief(c) for c in (detail.get("clusters") or [])[:5] if isinstance(c, dict)],
            "recent_articles": [{"date": date_only(a.get("pub_date")), "source": a.get("source"), "title": a.get("title"),
                                 "url": a.get("url")} for a in (detail.get("articles") or [])[:5] if isinstance(a, dict)],
            "related": {t: co[t][:6] for t in PRIMARY_ENTITY_TYPES if co.get(t)},
            "totals": {"clusters": detail.get("clusters_total"), "articles": detail.get("articles_total")},
            "other_matches": [{"value": h.get("entity_value"), "type": h.get("entity_type")} for h in hits[1:4]],
            "lookback_days": detail.get("lookback_days"),
        }, cost

    # -- get_vulnerability -------------------------------------------------------
    async def tool_get_vulnerability(self, cve_id: Optional[str] = None, cve_ids: Optional[list[str]] = None):
        wanted: list[str] = []
        for c in ([cve_id] if cve_id else []) + list(cve_ids or []):
            c = c.strip().upper()
            if c and c not in wanted:
                wanted.append(c)
        if not wanted:
            raise ToolInputError("give `cve_id` (one CVE) or `cve_ids` (up to 20)")
        if len(wanted) > MAX_BATCH_CVES:
            raise ToolInputError(f"at most {MAX_BATCH_CVES} CVEs per call")
        if len(wanted) == 1 and not cve_ids:
            body, cost = await self.client.get(f"/vulnerabilities/{quote(wanted[0], safe='')}")
            return self.shape.cve(body, full=True), cost
        # Batch: in Nov 2026 one user's agent made 1,100 single lookups in
        # bursts of 30-50, one round trip each. Same credits, one tool call.
        cost, found, missing, stopped = 0, [], [], {}
        for i, c in enumerate(wanted):
            try:
                body, c1 = await self.client.get(f"/vulnerabilities/{quote(c, safe='')}")
            except ApiError as e:
                if e.status == 429 and i:
                    stopped = rate_limited(e, wanted[i:])
                    break
                if e.status != 404:
                    raise
                cost += e.cost
                missing.append(c)
                continue
            cost += c1
            found.append(self.shape.cve(body, full=False) | {"affected": cpe_products(body.get("cpe_configurations"))})
        return {"requested": len(wanted), "count": len(found), "not_found": missing, **stopped, "cves": found}, cost

    # -- exploited_vulnerabilities -------------------------------------------------
    async def tool_exploited_vulnerabilities(self, days: int = 7, kev_only: bool = True, has_exploit: bool = False,
                                             severity: Optional[str] = None, vendor: Optional[str] = None,
                                             product: Optional[str] = None, limit: int = 10):
        params = {"days": days, "kev_only": "true" if kev_only else "false", "has_exploit": "true" if has_exploit else "false",
                  "severity": severity, "vendor": vendor, "product": product, "limit": limit}
        body, cost = await self.client.get("/vulnerabilities", params)
        filters = {k: v for k, v in {"kev_only": kev_only, "has_exploit": has_exploit, "severity": severity, "vendor": vendor,
                                     "product": product}.items() if v}
        return {
            "days": body.get("days") or days,
            "filters": filters,
            "total": body.get("total"),
            "count": len(body.get("cves") or []),
            "cves": [self.shape.cve(c, full=False) for c in (body.get("cves") or [])[:limit] if isinstance(c, dict)],
        }, cost

    # -- trending_entities -----------------------------------------------------------
    async def tool_trending_entities(self, time_filter: str = "7d", entity_types: Optional[list[str]] = None, limit: int = 5):
        body, cost = await self.client.get("/entities/trending", {"time_filter": time_filter, "limit": limit})
        trending = body.get("trending") if isinstance(body.get("trending"), dict) else {}
        wanted = [t.strip() for t in (entity_types or []) if t.strip()]
        out: dict[str, list[dict]] = {}
        for etype in sorted(trending.keys()):
            if wanted and etype not in wanted:
                continue
            if not wanted and etype in INDICATOR_TYPES:
                continue
            rows = [r for r in (trending.get(etype) or []) if isinstance(r, dict) and r.get("value")]
            if not rows:
                continue
            out[etype] = [{"value": r.get("value"), "mentions": r.get("frequency"), "change_pct": r.get("change"),
                           "is_new": bool(r.get("is_new")), "url": self.shape.entity_url(etype, str(r.get("value")))}
                          for r in rows[:limit]]
        return {"time_filter": body.get("time_filter") or time_filter, "entities": out}, cost

    # -- api_budget ------------------------------------------------------------------
    async def tool_api_budget(self):
        # GET /me costs nothing and answers on the hosted endpoint too, where
        # every request is a fresh session with no headers to report yet.
        account: dict[str, Any] = {}
        last = self.client.budget.snapshot().get("last_error") or {}
        if self.client.has_key and last.get("status") != 401:  # a rejected key gets nothing from /me either
            try:
                me, _ = await self.client.get("/me")
                if isinstance(me, dict):
                    key = me.get("key") if isinstance(me.get("key"), dict) else {}
                    account = {"plan": me.get("tier"), "rate_limit": me.get("rate_limit"),
                               "credits_used_today": (me.get("credits") or {}).get("used_today"),
                               "credit_pack_balance": (me.get("credits") or {}).get("pack_balance"),
                               "scopes": key.get("scopes"), "request_costs": me.get("request_costs")}
            except ApiError:
                account = {}
        snap = self.client.budget.snapshot()
        return {
            "key_configured": self.client.has_key,
            "key_source": self.client.key_source,
            "api_base": self.client.base,
            **({"account": account} if account else {}),
            **snap,
            "advice": "Most reads cost 1 credit; search_everything 5; watch_hits, ransomware_trends and recent_iocs 3. "
                      "`scopes` shows which tools this key can use: my_alerts needs alerts:read, "
                      "list_customers needs mssp:read, saved feeds need feeds:read.",
        }, 0

    # -- lookup_ioc ------------------------------------------------------------------
    async def tool_lookup_ioc(self, indicators: list[str], limit: int = 3):
        wanted: list[str] = []
        for raw in indicators:
            v = refang(str(raw))
            if v and v not in wanted:
                wanted.append(v)
        if not wanted:
            raise ToolInputError("give at least one indicator")
        if len(wanted) > MAX_BATCH_IOCS:
            raise ToolInputError(f"at most {MAX_BATCH_IOCS} indicators per call")
        cost, rows, stopped = 0, [], {}
        for i, v in enumerate(wanted):
            kind = guess_indicator_type(v)
            if kind == "email":
                rows.append({"indicator": v, "type": kind, "seen": None,
                             "note": "email addresses are not looked up through this server"})
                continue
            try:
                body, c = await self.client.get("/iocs/lookup", {"value": v, "limit": max(limit, 1)})
            except ApiError as e:
                if e.status != 429 or not any(r["seen"] is not None for r in rows):
                    raise
                stopped = rate_limited(e, wanted[i:])
                break
            cost += c
            clusters = [x for x in (body.get("clusters") or []) if isinstance(x, dict)]
            row: dict[str, Any] = {
                "indicator": v,
                "type": next((x.get("matched_entity_type") for x in clusters if x.get("matched_entity_type")), kind),
                "seen": bool(clusters),
                "report_count": body.get("count", len(clusters)),
                "categories": list(body.get("categories") or []),
            }
            if clusters:
                row["reports"] = [{
                    "title": x.get("title"), "date": date_only(x.get("created_at")),
                    "threat_score": x.get("threat_score"), "confidence": x.get("confidence"),
                    "matched_as": x.get("matched_entity_value"), "url": self.shape.cluster_url(x),
                } for x in clusters[:limit]]
            rows.append(row)
        seen = sum(1 for r in rows if r.get("seen"))
        return {
            "checked": len(rows),
            "seen": seen,
            **stopped,
            "results": rows,
            "note": ("seen=true means threat reporting ThreatCluster tracks names this indicator (cite the report url). "
                     "seen=false means no tracked report names it; that is not a verdict that it is safe."),
        }, cost

    # -- recent_iocs -----------------------------------------------------------------
    async def tool_recent_iocs(self, hours: int = 24, types: str = "all", category: Optional[str] = None,
                               confidence: str = "confirmed", limit: int = 50):
        body, cost = await self.client.get("/iocs/feed", {"hours": hours, "types": types, "category": category,
                                                          "confidence": confidence, "format": "json"})
        rows = [r for r in (body.get("iocs") or []) if isinstance(r, dict)
                and (r.get("type") or r.get("ioc_type")) != "email"]
        by_type: dict[str, int] = {}
        for r in rows:
            t = str(r.get("type") or r.get("ioc_type"))
            by_type[t] = by_type.get(t, 0) + 1
        return {
            "hours": body.get("hours") or hours,
            "filters": {k: v for k, v in {"types": types if types != "all" else None, "category": category,
                                          "confidence": confidence}.items() if v},
            "total": len(rows),
            "by_type": by_type,
            "count": min(len(rows), limit),
            "indicators": [{
                "type": r.get("type") or r.get("ioc_type"), "value": r.get("value"),
                "confidence": r.get("confidence"), "categories": list(r.get("categories") or []),
                "reason": trunc(r.get("reason"), 240), "first_seen": date_only(r.get("first_seen")),
            } for r in rows[:limit]],
            "note": "Use lookup_ioc on any value to get the reports that name it.",
        }, cost

    # -- early_signals ---------------------------------------------------------------
    async def tool_early_signals(self, kind: str = "early_warning", time_filter: str = "7d", limit: int = 10):
        path = "/early-warning" if kind == "early_warning" else "/breaking"
        body, cost = await self.client.get(path, {"time_filter": time_filter, "limit": limit})
        rows = [c for c in (body.get("threats") or []) if isinstance(c, dict)]
        return {
            "kind": kind,
            "time_filter": body.get("time_filter") or time_filter,
            "count": len(rows),
            "clusters": [self.shape.cluster(c, 300) | {"sources_count": len(c.get("sources") or [])} for c in rows[:limit]],
            "note": ("early_warning: disclosures seen in a single first-hand source (vendor advisory, researcher, "
                     "leak site) before wider coverage; treat as unconfirmed. breaking: stories several independent "
                     "sources covered within hours."),
        }, cost

    # -- ransomware_group ------------------------------------------------------------
    async def tool_ransomware_group(self, name: str, victims: int = 10):
        name = name.strip()
        tries = [name, name.lower(), re.sub(r"[\s\-_.]+", "", name.lower())]
        body, cost, last_err = None, 0, None
        for t in dict.fromkeys(tries):
            try:
                body, c = await self.client.get(f"/darkweb/ransomware/group/{quote(t, safe='')}")
                cost += c
                break
            except ApiError as e:
                if e.status != 404:
                    raise
                cost += e.cost
                last_err = e
        if body is None:
            return {"found": False, "name": name,
                    "message": f"no ransomware leak-site group named '{name}' is tracked; try search_everything "
                               f"or lookup_entity for actors that do not run a leak site",
                    **({"api_message": last_err.message} if last_err else {})}, cost
        ents = normalise_entities(body.get("entities"))
        mirrors = [m for m in (body.get("mirrors") or []) if isinstance(m, dict)]
        recent = [v for v in (body.get("recent_victims") or []) if isinstance(v, dict) and not v.get("delisted")]
        sectors: dict[str, int] = {}
        countries: dict[str, int] = {}
        for v in recent:
            if v.get("sector"):
                sectors[v["sector"]] = sectors.get(v["sector"], 0) + 1
            if v.get("country"):
                countries[v["country"]] = countries.get(v["country"], 0) + 1
        gname = str(body.get("name") or name)
        return {
            "found": True,
            "group": gname,
            "active": body.get("active"),
            "first_seen": date_only(body.get("first_seen")),
            "last_post": date_only(body.get("last_seen")),
            "victim_count": body.get("victim_count"),
            "description": trunc(body.get("corpus_description") or body.get("description"), 900),
            "tools": list(body.get("tools") or [])[:25],
            "leak_site": {"mirrors": len(mirrors), "mirrors_up": sum(1 for m in mirrors if m.get("alive")),
                          "last_checked": date_only(max((m.get("last_checked_at") or "" for m in mirrors), default=None))},
            "recent_sectors": sorted(([{"sector": k, "count": n} for k, n in sectors.items()]), key=lambda x: -x["count"])[:8],
            "recent_countries": sorted(([{"country": k, "count": n} for k, n in countries.items()]), key=lambda x: -x["count"])[:8],
            "industries_named": ents.get("industry", [])[:12],
            "recent_victims": [self.shape.victim({**v, "group": gname}) for v in recent[:victims]],
            "url": self.shape.group_url(gname),
            "profile_url": self.shape.entity_url("ransomware_group", gname),
            "note": "Victims are claims posted by the group, not confirmed breaches.",
        }, cost

    # -- ransomware_trends -----------------------------------------------------------
    async def tool_ransomware_trends(self, weeks: int = 12, sector: Optional[str] = None, top_groups: int = 10):
        body, cost = await self.client.get("/darkweb/trends", {"weeks": weeks, "heatmap_weeks": min(weeks, 12),
                                                               "heatmap_top_n": top_groups, "industry_days": weeks * 7,
                                                               "sector": sector})
        hm = body.get("group_heatmap") if isinstance(body.get("group_heatmap"), dict) else {}
        cells = hm.get("cells") if isinstance(hm.get("cells"), dict) else {}
        groups = [{"group": g, "weekly": list(cells.get(g) or []), "total": sum(int(x or 0) for x in (cells.get(g) or [])),
                   "url": self.shape.group_url(str(g))} for g in (hm.get("groups") or [])]
        weekly = [{"week": w.get("week"), "victims": w.get("count")} for w in (body.get("victims_weekly") or []) if isinstance(w, dict)]
        # The API returns the current, unfinished week last, and can return one partial
        # week first (more entries than asked for). The change compares complete weeks only.
        complete = weekly[len(weekly) - weeks:] if len(weekly) > weeks else list(weekly)
        partial = bool(weekly) and str(weekly[-1]["week"] or "")[:10] == week_monday(self.now())
        if partial:
            complete = complete[:-1]
        counts = [w["victims"] or 0 for w in complete]
        half = len(counts) // 2
        change = None
        if half >= 2 and sum(counts[:half]):
            change = round(100 * (sum(counts[half:]) - sum(counts[:half])) / sum(counts[:half]))
        return {
            "weeks": weeks,
            "sector": sector,
            "victims_weekly": weekly,
            "change_pct_second_half_vs_first": change,
            "latest_week_partial": partial,
            "top_industries": [{"industry": r.get("industry"), "victims": r.get("count")}
                               for r in (body.get("top_industries") or [])[:12] if isinstance(r, dict)],
            "group_weeks": list(hm.get("weeks") or []),
            "top_groups": sorted(groups, key=lambda g: -g["total"]),
            "note": ("Counts are leak-site postings (claims). victims_weekly is as returned, so its latest week may be "
                     "partial (see latest_week_partial); the change compares complete weeks only."),
        }, cost

    # -- related_entities ------------------------------------------------------------
    async def tool_related_entities(self, name: str, entity_type: Optional[str] = None,
                                    related_types: Optional[list[str]] = None, limit: int = 15):
        name = name.strip()
        found, cost = await self.client.get("/entities/search", {"q": name, "entity_type": entity_type, "limit": 3})
        hits = [h for h in (found.get("entities") or []) if isinstance(h, dict) and h.get("entity_value")]
        if not hits:
            return {"found": False, "name": name, "entity_type": entity_type,
                    "message": f"no entity in the corpus matches '{name}'"}, cost
        etype, evalue = str(hits[0].get("entity_type") or entity_type), str(hits[0]["entity_value"])
        body, c2 = await self.client.get(f"/entities/{quote(etype, safe='')}/{quote(evalue, safe='')}/related",
                                         {"limit": 50, "sub": "true"})
        cost += c2
        wanted = {t.strip() for t in (related_types or []) if t.strip()}
        rel = [r for r in (body.get("related") or []) if isinstance(r, dict) and r.get("entity_value")
               and r.get("entity_type") != "email" and (not wanted or r.get("entity_type") in wanted)]
        grouped: dict[str, list[dict]] = {}
        for r in rel[:max(limit, 1) * (1 if wanted else 3)]:
            t = str(r["entity_type"])
            if len(grouped.get(t, [])) >= limit:
                continue
            grouped.setdefault(t, []).append({"value": r["entity_value"], "shared_clusters": r.get("shared_clusters"),
                                              "url": self.shape.entity_url(t, str(r["entity_value"]))})
        return {
            "found": True,
            "entity": {"type": etype, "value": evalue, "url": self.shape.entity_url(etype, evalue)},
            "related_types": sorted(wanted) or None,
            "related": grouped,
            "pairs": [{"a": p.get("source"), "b": p.get("target"), "shared_clusters": p.get("shared_clusters")}
                      for p in (body.get("sub_relationships") or [])[:10] if isinstance(p, dict)] if not wanted else [],
            "note": ("Relations are co-occurrence in the same incident clusters, ranked by how many clusters share "
                     "both; they are leads to verify with get_threat, not attribution."),
        }, cost

    # -- my_feed ---------------------------------------------------------------------
    async def _my_feeds(self, customer_id: Optional[int]) -> tuple[Optional[list[dict]], int]:
        try:
            body, c = await self.client.get("/feeds", {"mssp_customer_id": customer_id})
        except ApiError as e:
            if e.status in (401, 403):
                return None, e.cost
            raise
        return [f for f in (body.get("feeds") or []) if isinstance(f, dict)], c

    async def tool_my_feed(self, feed: Optional[str] = None, time_filter: str = "7d", sort_by: str = "latest",
                           keyword: Optional[str] = None, customer_id: Optional[int] = None, limit: int = 10):
        feeds, cost = await self._my_feeds(customer_id)
        listed = [{"id": f.get("id"), "name": f.get("name"), "tracked_entities": f.get("entity_count")} for f in (feeds or [])]
        params: dict[str, Any] = {"time_filter": time_filter, "sort_by": sort_by, "keyword": keyword,
                                  "limit": limit, "mssp_customer_id": customer_id, "content_type": "threats"}
        chosen = None
        if feed:
            needle = feed.strip().lower()
            if feeds is None:
                raise ToolInputError("this key cannot read saved feeds (feeds:read scope); "
                                     "call my_feed without `feed` for the account's own watch feed")
            chosen = next((f for f in feeds if str(f.get("id")).lower() == needle), None) or \
                next((f for f in feeds if str(f.get("name") or "").lower() == needle), None) or \
                next((f for f in feeds if needle in str(f.get("name") or "").lower()), None)
            if chosen is None:
                raise ToolInputError(f"no saved feed matches '{feed}'. Saved feeds: "
                                     + (", ".join(str(f.get("name")) for f in feeds) or "none"))
            params.update(feed_type="custom", feed_id=chosen.get("id"))
        else:
            params.update(feed_type="my_feed")
        body, c = await self.client.get("/feed", params)
        cost += c
        rows = [r for r in (body.get("items") or body.get("threats") or []) if isinstance(r, dict) and r.get("cluster_id")]
        out: dict[str, Any] = {
            "feed": chosen.get("name") if chosen else "watch feed (the account's watched topics)",
            "customer_id": customer_id,
            "time_filter": body.get("time_filter") or time_filter,
            "sort_by": sort_by,
            "total": body.get("total"),
            "count": len(rows[:limit]),
            "clusters": [self.shape.cluster(r, 300) for r in rows[:limit]],
            "saved_feeds": listed if feeds is not None else None,
        }
        if not rows and not chosen:
            out["note"] = ("Nothing matched the account's watched topics in this window. Watches are set at "
                           f"{self.shape.site}/settings; or pass `feed` to read a saved feed.")
        return out, cost

    # -- my_alerts -------------------------------------------------------------------
    async def tool_my_alerts(self, state: str = "any", days: int = 7, customer_id: Optional[int] = None,
                             limit: int = 20, resolve: int = 5):
        # Day granularity (00:00 UTC, `days` days back): stable within a day,
        # and the replay harness ignores `since` when matching recordings.
        since = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() - days * 86400, timezone.utc)
        body, cost = await self.client.get("/alerts", {"state": None if state == "any" else state, "limit": 200,
                                                       "since": since.strftime("%Y-%m-%dT00:00:00Z"),
                                                       "mssp_customer_id": customer_id})
        rows = [a for a in (body.get("alerts") or []) if isinstance(a, dict)]
        by_rule: dict[str, int] = {}
        for a in rows:
            by_rule[str(a.get("rule_name"))] = by_rule.get(str(a.get("rule_name")), 0) + 1
        titles: dict[str, dict] = {}
        refs = []
        for a in rows:
            ref = str(a.get("entity_ref") or "")
            if re.fullmatch(r"[0-9a-fA-F-]{32,36}", ref) and ref not in refs:
                refs.append(ref)
        for ref in refs[:resolve]:
            try:
                c, c1 = await self.client.get(f"/threats/{quote(ref, safe='')}")
                cost += c1
                titles[ref] = {"title": c.get("ai_title") or c.get("title"), "threat_score": c.get("threat_score"),
                               "url": self.shape.cluster_url(c)}
            except ApiError as e:
                cost += e.cost
                if e.status not in (403, 404):
                    raise

        def target(a: dict) -> dict:
            ref = str(a.get("entity_ref") or "")
            if ref.upper().startswith("CVE-"):
                return {"type": "cve", "id": ref.upper(), "url": self.shape.cve_url(ref)}
            if ref in titles:
                return {"type": "cluster", "id": ref} | titles[ref]
            if re.fullmatch(r"[0-9a-fA-F-]{32,36}", ref):
                return {"type": "cluster", "id": ref, "url": self.shape.cluster_url({"cluster_id": ref})}
            return {"type": a.get("rule_source") or "other", "id": ref}

        return {
            "days": days,
            "state": state,
            "customer_id": customer_id,
            "total": len(rows),
            "total_capped": len(rows) >= 200,
            "open": sum(1 for a in rows if a.get("disposition") in (None, "open")),
            "by_rule": [{"rule": k, "count": n} for k, n in sorted(by_rule.items(), key=lambda x: -x[1])][:10],
            "count": min(len(rows), limit),
            "alerts": [{
                "rule": a.get("rule_name"), "fired_at": a.get("triggered_at"),
                "state": a.get("disposition") or "open", "customer_id": a.get("mssp_customer_id"),
                "target": target(a),
            } for a in rows[:limit]],
        }, cost

    # -- watch_hits ------------------------------------------------------------------
    async def tool_watch_hits(self, keywords: list[str], limit: int = 10):
        terms = []
        for k in keywords:
            k = str(k).strip()
            if k and k.lower() not in [t.lower() for t in terms]:
                terms.append(k)
        if not terms:
            raise ToolInputError("give at least one keyword (a company name, brand or domain)")
        body, cost = await self.client.get("/darkweb/keyword-hits", {"keywords": ",".join(terms[:10]), "per_bucket_limit": limit})
        hits = body.get("hits") if isinstance(body.get("hits"), dict) else {}
        victims = [v for v in (hits.get("victims") or []) if isinstance(v, dict)]
        groups = [g for g in (hits.get("groups") or []) if isinstance(g, dict)]
        return {
            "keywords": terms[:10],
            "total": body.get("total", len(victims) + len(groups)),
            "victims": [self.shape.victim(v) for v in victims[:limit]],
            "groups": [{"group": g.get("name") or g.get("group_name"), "url": self.shape.group_url(str(g.get("name") or g.get("group_name") or ""))}
                       for g in groups[:limit]],
            "note": ("Substring matches on ransomware leak-site victim names and group names. A match is a claim by a "
                     "group and may be a different organisation with a similar name: check the victim page."),
        }, cost

    # -- list_customers --------------------------------------------------------------
    async def tool_list_customers(self, search: Optional[str] = None, limit: int = 25):
        body, cost = await self.client.get("/mssp/customers", {"search": search, "limit": limit})
        rows = [r for r in (body.get("customers") or []) if isinstance(r, dict)]
        return {
            "total": body.get("total", len(rows)),
            "customers": [{"customer_id": r.get("id"), "name": r.get("name"), "domain": r.get("domain"),
                           "sector": r.get("sector"), "country": r.get("country"), "active": r.get("is_active")}
                          for r in rows[:limit]],
            "note": "Pass customer_id to my_feed or my_alerts to work inside one customer's scope.",
        }, cost

    # -- write tools (v0.4.0) ---------------------------------------------------------
    # Watches, alert rules and saved feeds created from chat. Every one acts on
    # the caller's own account (or one of its managed customers) and nothing
    # else; deletes take an exact id or topic. Clients see readOnlyHint=false.

    async def tool_manage_watches(self, add: Optional[list[str]] = None, remove: Optional[list[str]] = None,
                                  customer_id: Optional[int] = None):
        cur, cost = await self.client.get("/keywords", {"mssp_customer_id": customer_id})
        rows = [{"topic": r.get("keyword"), "type": r.get("entity_type"), "active": r.get("is_active", True)}
                for r in (cur.get("keywords") or []) if isinstance(r, dict) and r.get("keyword")]
        report: dict[str, list[str]] = {"added": [], "paused": [], "already_watched": [], "removed": [], "not_watched": []}
        for kw in [a.strip() for a in (add or []) if a and a.strip()][:25]:
            if any(str(r["topic"]).lower() == kw.lower() for r in rows):
                report["already_watched"].append(kw)
                continue
            body, c = await self.client.send("POST", "/keywords", None, {"keyword": kw, "mssp_customer_id": customer_id})
            cost += c
            paused = bool(body.get("paused"))
            report["paused" if paused else "added"].append(kw)
            rows.append({"topic": kw, "type": None, "active": not paused})
        for kw in [r.strip() for r in (remove or []) if r and r.strip()]:
            try:
                _, c = await self.client.send("DELETE", f"/keywords/{quote(kw, safe='')}", {"mssp_customer_id": customer_id})
                cost += c
                report["removed"].append(kw)
                rows = [r for r in rows if str(r["topic"]).lower() != kw.lower()]
            except ApiError as e:
                if e.status != 404:
                    raise
                cost += e.cost
                report["not_watched"].append(kw)
        out: dict[str, Any] = {k: v for k, v in report.items() if v}
        out.update({
            "customer_id": customer_id,
            "watching": rows,
            "active_count": sum(1 for r in rows if r["active"]),
            "note": ("Watched topics drive my_feed, the daily digest and the account's feed alerts. "
                     "A paused topic is saved but over the plan's cap, so it does not match until there is room."),
        })
        return out, cost

    async def _preview(self, path: str, rule_id: str, kind: str) -> tuple[dict, int]:
        try:
            pv, c = await self.client.send("POST", f"{path}/{quote(rule_id, safe='')}/test")
        except ApiError as e:
            return {"error": e.message}, e.cost
        if kind == "stories":
            rows = [m for m in (pv.get("matching_clusters") or []) if isinstance(m, dict)]
            return {"window_days": pv.get("window_days"), "would_have_matched": pv.get("total_matches"),
                    "examples": [{"title": m.get("title"), "threat_score": m.get("threat_score"),
                                  "date": date_only(m.get("created_at")),
                                  "url": self.shape.cluster_url({"cluster_id": m.get("cluster_id")})} for m in rows[:5]]}, c
        rows = [m for m in (pv.get("matches") or []) if isinstance(m, dict)]
        scores = [cvss_of(m)[0] for m in rows[:5]]
        return {"window_days": pv.get("preview_window_days"), "would_have_matched": pv.get("match_count"),
                "examples": [{"cve_id": m.get("cve_id"), "cvss": sc["score"], "cvss_version": sc["version"], "in_kev": m.get("in_kev"),
                              "has_exploit": m.get("has_exploit"), "url": self.shape.cve_url(str(m.get("cve_id") or ""))}
                             for m, sc in zip(rows[:5], scores)]}, c

    async def tool_create_alert_rule(self, name: str, companies: Optional[list[str]] = None,
                                     products: Optional[list[str]] = None, actors: Optional[list[str]] = None,
                                     ransomware_groups: Optional[list[str]] = None, malware: Optional[list[str]] = None,
                                     attack_types: Optional[list[str]] = None, countries: Optional[list[str]] = None,
                                     industries: Optional[list[str]] = None, keywords: Optional[list[str]] = None,
                                     match: str = "any", email: bool = True, customer_id: Optional[int] = None):
        conditions: list[dict] = []
        for etype, vals, how in (("company", companies, "exact"), ("product", products, "exact"),
                                 ("apt_group", actors, "exact"), ("ransomware_group", ransomware_groups, "exact"),
                                 ("malware", malware, "exact"), ("attack_type", attack_types, "exact"),
                                 ("country", countries, "exact"), ("industry", industries, "exact"),
                                 ("custom", keywords, "contains")):
            for v in vals or []:
                if v and v.strip():
                    conditions.append({"entity_type": etype, "entity_value": v.strip(), "match_type": how})
        if not conditions:
            raise ToolInputError("give at least one thing to match: companies, products, actors, ransomware_groups, "
                                 "malware, attack_types, countries, industries or keywords")
        body, cost = await self.client.send("POST", "/alert-rules", None, {
            "name": name.strip()[:100], "logic_operator": "AND" if match == "all" else "OR",
            "conditions": conditions[:50], "notify_email": email, "notify_webhook": True,
            "mssp_customer_id": customer_id})
        rule = body.get("rule") if isinstance(body.get("rule"), dict) else {}
        rid = str(rule.get("rule_uuid") or rule.get("uuid") or "")
        preview, c = await self._preview("/alert-rules", rid, "stories") if rid else ({}, 0)
        cost += c
        return {
            "created": True, "rule_id": rid, "kind": "stories", "name": rule.get("name") or name,
            "match": match, "conditions": [{"type": x["entity_type"], "value": x["entity_value"]} for x in conditions[:50]],
            "delivery": {"in_app": True, "email": email, "webhooks": "every active webhook on the account"},
            "customer_id": customer_id,
            "preview": preview,
            "note": "It fires on new incidents from now on. my_rules lists it; delete_rule removes it.",
        }, cost

    async def tool_create_cve_alert(self, name: str, vendors: Optional[list[str]] = None,
                                    products: Optional[list[str]] = None, keywords: Optional[list[str]] = None,
                                    min_severity: Optional[str] = None, cvss_min: Optional[int] = None,
                                    epss_percentile_min: Optional[int] = None, kev_only: bool = False,
                                    exploit_only: bool = False, ransomware_only: bool = False, email: bool = True,
                                    customer_id: Optional[int] = None):
        levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        payload: dict[str, Any] = {"name": name.strip()[:100], "match_logic": "AND",
                                   "notify_email": email, "notify_webhook": True, "notify_inapp": True,
                                   "mssp_customer_id": customer_id}
        for k, v in (("vendors", vendors), ("products", products), ("keywords", keywords)):
            vv = [x.strip() for x in (v or []) if x and x.strip()]
            if vv:
                payload[k] = vv
        if min_severity:
            payload["severity"] = levels[levels.index(min_severity.upper()):]
        if cvss_min:
            payload["cvss_min"] = cvss_min
        if epss_percentile_min:
            payload["epss_percentile_min"] = round(epss_percentile_min / 100, 2)
        if kev_only:
            payload["require_kev"] = True
        if exploit_only:
            payload["require_exploit"] = True
        if ransomware_only:
            payload["ransomware_use"] = ["Known"]
        if not any(k in payload for k in ("vendors", "products", "keywords", "severity", "cvss_min",
                                          "epss_percentile_min", "require_kev", "require_exploit", "ransomware_use")):
            raise ToolInputError("give at least one filter: vendors, products, keywords, min_severity, cvss_min, "
                                 "epss_percentile_min, kev_only, exploit_only or ransomware_only")
        body, cost = await self.client.send("POST", "/cve-alerts", None, payload)
        rule = body.get("rule") if isinstance(body.get("rule"), dict) else {}
        rid = str(rule.get("rule_uuid") or rule.get("uuid") or "")
        preview, c = await self._preview("/cve-alerts", rid, "cves") if rid else ({}, 0)
        cost += c
        filters = {k: v for k, v in payload.items() if k not in ("name", "match_logic", "notify_email", "notify_webhook",
                                                                  "notify_inapp", "mssp_customer_id")}
        return {
            "created": True, "rule_id": rid, "kind": "cves", "name": rule.get("name") or name,
            "filters": filters, "delivery": {"in_app": True, "email": email, "webhooks": "every active webhook on the account"},
            "customer_id": customer_id, "preview": preview,
            "note": "Every filter set must match. It fires on new and updated CVEs from now on. my_rules lists it; delete_rule removes it.",
        }, cost

    async def tool_my_rules(self, customer_id: Optional[int] = None):
        cost = 0
        rules: list[dict] = []
        for path, kind in (("/alert-rules", "stories"), ("/cve-alerts", "cves")):
            body, c = await self.client.get(path, {"mssp_customer_id": customer_id})
            cost += c
            for r in body.get("rules") or []:
                if not isinstance(r, dict):
                    continue
                rules.append({"rule_id": r.get("rule_uuid") or r.get("uuid"), "kind": kind, "name": r.get("name"),
                              "active": r.get("is_active"), "follows_feed": r.get("source_feed_id") is not None,
                              "conditions": r.get("conditions") if kind == "stories" else None,
                              "created": date_only(r.get("created_at"))})
        for r in rules:
            if r["conditions"] is None:
                del r["conditions"]
            else:
                r["conditions"] = [{"type": c.get("entity_type"), "value": c.get("entity_value")}
                                   for c in r["conditions"] if isinstance(c, dict)][:20]
        return {"customer_id": customer_id, "count": len(rules), "rules": rules}, cost

    async def tool_delete_rule(self, rule_id: str, kind: Optional[str] = None):
        rid = rule_id.strip()
        paths = {"stories": ["/alert-rules"], "cves": ["/cve-alerts"]}.get(kind or "", ["/alert-rules", "/cve-alerts"])
        cost = 0
        for path in paths:
            try:
                _, c = await self.client.send("DELETE", f"{path}/{quote(rid, safe='')}")
                cost += c
                return {"deleted": True, "rule_id": rid, "kind": "stories" if path == "/alert-rules" else "cves",
                        "note": "Alerts it already sent stay in my_alerts."}, cost
            except ApiError as e:
                if e.status != 404:
                    raise
                cost += e.cost
        raise ToolInputError(f"no rule with id '{rid}' on this account; my_rules lists the ids")

    async def tool_create_feed(self, name: str, keywords: list[str], description: Optional[str] = None,
                               customer_id: Optional[int] = None):
        kws = [k.strip() for k in keywords if k and k.strip()]
        if not kws:
            raise ToolInputError("give at least one keyword")
        body, cost = await self.client.send("POST", "/feeds", None, {"name": name.strip()[:100], "keywords": kws[:50],
                                                                     "description": description, "mssp_customer_id": customer_id})
        return {"created": True, "feed_id": body.get("feed_id"), "name": body.get("name") or name,
                "keywords_added": body.get("keywords_added"), "customer_id": customer_id,
                "note": f"Read it with my_feed (feed=\"{body.get('name') or name}\")."}, cost

    # -- daily_brief -----------------------------------------------------------------
    async def tool_daily_brief(self, period: str = "24h", country: Optional[str] = None, sector: Optional[str] = None,
                               include_watch_feed: bool = True):
        days = 1 if period == "24h" else 7
        cost = 0
        top, c = await self.client.get("/threats", {"time_filter": period, "limit": 8, "sort_by": "trending"})
        cost += c
        early, c = await self.client.get("/early-warning", {"time_filter": period, "limit": 5})
        cost += c
        kev, c = await self.client.get("/vulnerabilities", {"days": max(days, 2), "kev_only": "true", "limit": 10})
        cost += c
        facet_params: dict[str, Any] = {"days": days}
        if country:
            facet_params["country"] = country.upper()
        if sector:
            facet_params["sector"] = sector
        facets, c = await self.client.get("/darkweb/ransomware/victims/facets", facet_params)
        cost += c
        vic, c = await self.client.get("/darkweb/ransomware/victims", {"days": days, "limit": 10,
                                                                         "country": country.upper() if country else None,
                                                                         "sector": sector})
        cost += c
        watch = None
        if include_watch_feed:
            try:
                f, c = await self.client.get("/feed", {"feed_type": "my_feed", "time_filter": period, "limit": 5,
                                                       "sort_by": "latest", "content_type": "threats"})
                cost += c
                watch = [self.shape.cluster_brief(r) for r in (f.get("items") or f.get("threats") or [])[:5]
                         if isinstance(r, dict) and r.get("cluster_id")]
            except ApiError as e:
                cost += e.cost
                watch = None
        groups = [{"group": g.get("value"), "victims": g.get("count"), "url": self.shape.group_url(str(g.get("value")))}
                  for g in (facets.get("groups") or [])[:6] if isinstance(g, dict)]
        return {
            "period": period,
            "top_stories": [self.shape.cluster(r, 220) for r in (top.get("threats") or [])[:8] if isinstance(r, dict)],
            "early_warning": [self.shape.cluster_brief(r) for r in (early.get("threats") or [])[:5] if isinstance(r, dict)],
            "kev_added": [self.shape.cve(r, full=False) for r in (kev.get("cves") or [])[:10] if isinstance(r, dict)],
            "ransomware": {
                "listings_in_period": sum(int(g.get("count") or 0) for g in (facets.get("groups") or []) if isinstance(g, dict)),
                "most_active_groups": groups,
                "filters": {k: v for k, v in {"country": country.upper() if country else None, "sector": sector}.items() if v},
                "newest_listings": [self.shape.victim(v) for v in (vic.get("victims") or [])[:10] if isinstance(v, dict)],
            },
            **({"watch_feed": watch} if watch is not None else {}),
            "note": "Leak-site listings are claims. Use get_threat on the stories that matter before summarising them.",
        }, cost


def merge_notices(notices: list[dict]) -> dict:
    """One notice for the tool result: the API's own object when there was one,
    otherwise the messages joined and the link fields of the first that has
    them. trial_started is true when any call started the trial."""
    if len(notices) == 1:
        return dict(notices[0])
    out: dict[str, Any] = {"code": notices[0].get("code") or "tier_clamped",
                           "message": " ".join(str(n.get("message")) for n in notices)}
    for key in ("tier", "upgrade_url", "trial_url", "checkout_url", "trial_ends"):
        for n in notices:
            if n.get(key):
                out[key] = n[key]
                break
    if any(n.get("trial_started") for n in notices):
        out["trial_started"] = True
    return out


def render_prompt(spec: dict, args: Optional[dict]) -> str:
    """Fill {today}, {question_block} and any {argument} placeholder."""
    today = datetime.now(timezone.utc).strftime("%A %d %B %Y (UTC)")
    args = args or {}
    q = args.get("question")
    q = str(q).strip() if q is not None else ""
    block = f"\n\nQuestion: {q}" if q else ""
    text = spec["template"].replace("{today}", today).replace("{question_block}", block)
    for a in spec.get("arguments") or []:
        v = args.get(a["name"])
        text = text.replace("{" + a["name"] + "}", str(v).strip() if v not in (None, "") else (a.get("fallback") or "not given"))
    return text
