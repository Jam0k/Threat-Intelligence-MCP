import pytest

from threatcluster_mcp.tools import ToolInputError, tool_spec, validate_args


def schema(name):
    return tool_spec(name)["inputSchema"]


def test_defaults_filled():
    assert validate_args(schema("search_threats"), {"query": "lockbit"}) == {"query": "lockbit", "limit": 8}
    assert validate_args(schema("newest_threats"), {}) == {"time_filter": "24h", "limit": 10, "sort_by": "new"}
    assert validate_args(schema("api_budget"), None) == {}


@pytest.mark.parametrize("args,msg", [
    ({}, "missing required argument 'query'"),
    ({"query": None}, "missing required argument 'query'"),
    ({"query": "x", "zzz": 1}, "unknown argument 'zzz'"),
    ({"query": "x", "limit": 2.5}, "argument 'limit' must be an integer"),
    ({"query": "x", "limit": True}, "argument 'limit' must be an integer"),
    ({"query": "x", "limit": "3"}, "argument 'limit' must be an integer"),
    ({"query": 5}, "argument 'query' must be a string"),
    ({"query": ""}, "argument 'query' must be between 1 and 200 characters"),
    ({"query": "x", "alternatives": 5}, "argument 'alternatives' must be a list"),
    ({"query": "x", "alternatives": ["a"] * 6}, "argument 'alternatives' must be a list of at most 5 items"),
    ({"query": "x", "alternatives": ["a", 2]}, "argument 'alternatives[1]' must be a string"),
])
def test_search_threats_errors(args, msg):
    with pytest.raises(ToolInputError) as e:
        validate_args(schema("search_threats"), args)
    assert str(e.value) == msg


def test_out_of_range_integers_are_clamped():
    assert validate_args(schema("search_threats"), {"query": "x", "days": 0})["days"] == 1
    assert validate_args(schema("search_threats"), {"query": "x", "days": 91})["days"] == 90
    assert validate_args(schema("newest_threats"), {"limit": 50})["limit"] == 15


def test_aliases_and_string_lists():
    t = tool_spec("get_threat")
    assert validate_args(t["inputSchema"], {"cluster_id": "4cb63a79"}, t["arg_aliases"]) == {"identifier": "4cb63a79", "include_iocs": False, "include_attack_flow": False, "include_hunt_queries": False}
    assert validate_args(t["inputSchema"], {"identifier": "abcd", "cluster_id": "zzzz"}, t["arg_aliases"])["identifier"] == "abcd"
    t = tool_spec("search_everything")
    assert "alternatives" not in validate_args(t["inputSchema"], {"query": "x", "alternatives": ["y"]}, t["arg_aliases"])
    t = tool_spec("lookup_ioc")
    assert validate_args(t["inputSchema"], {"value": "1.2.3.4, evil[.]com"}, t["arg_aliases"])["indicators"] == ["1.2.3.4", "evil[.]com"]
    with pytest.raises(ToolInputError) as e:
        validate_args(t["inputSchema"], {"indicators": []}, t["arg_aliases"])
    assert str(e.value) == "argument 'indicators' must be a list of at least 1 items"


def test_enum_and_pattern():
    with pytest.raises(ToolInputError) as e:
        validate_args(schema("newest_threats"), {"time_filter": "90d"})
    assert str(e.value) == "argument 'time_filter' must be one of: 1h, 24h, 7d, 30d"
    with pytest.raises(ToolInputError) as e:
        validate_args(schema("get_vulnerability"), {"cve_id": "2026-1234"})
    assert str(e.value).startswith("argument 'cve_id' does not match the expected format")
    assert validate_args(schema("get_vulnerability"), {"cve_id": "cve-2026-83549"}) == {"cve_id": "cve-2026-83549"}
    with pytest.raises(ToolInputError):
        validate_args(schema("leak_site_victims"), {"country": "USA"})
    assert validate_args(schema("leak_site_victims"), {"country": "gb"})["country"] == "gb"


def test_boolean_and_float_integer():
    with pytest.raises(ToolInputError) as e:
        validate_args(schema("get_threat"), {"identifier": "abcd1234", "include_iocs": "yes"})
    assert str(e.value) == "argument 'include_iocs' must be true or false"
    # JSON clients sometimes send 3.0 for 3; accept whole floats.
    assert validate_args(schema("newest_threats"), {"limit": 3.0})["limit"] == 3


def test_not_an_object():
    with pytest.raises(ToolInputError) as e:
        validate_args(schema("api_budget"), [1])
    assert str(e.value) == "arguments must be an object"


def test_compact_attack_flow_steps():
    from threatcluster_mcp.tools import compact_attack_flow
    body = {"flow": {"confidence": "medium",
                     "nodes": [{"id": "a", "label": "Phishing email", "type": "action", "tactic": "TA0001", "technique": "T1566.001",
                                "sources": ["Malwarebytes"], "countermeasures": [{"id": "D3-MA", "label": "Message Analysis", "tactic": "Detect", "definition": "long"}]},
                               {"id": "b", "label": "PowerShell", "technique": "T1059.001"}],
                     "edges": [{"source": "a", "target": "b"}]}}
    out = compact_attack_flow(body)
    assert out["confidence"] == "medium"
    a, b = out["steps"]
    assert a["reported_by"] == ["Malwarebytes"] and a["next"] == ["b"]
    assert a["countermeasures"] == [{"id": "D3-MA", "label": "Message Analysis", "tactic": "Detect"}]
    assert "next" not in b and compact_attack_flow(None) == {"steps": []}
