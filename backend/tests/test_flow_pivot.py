"""Flow pivots: every field the product advertises as pivotable actually filters, and the list is the API's own."""
from __future__ import annotations

from pathlib import Path

A = "/api/v1"


def _capture(server, scenario_dir: Path) -> None:
    cap, job = server.analyze_file(scenario_dir / "10_mixed.pcap")
    assert job["status"] == "completed"


def test_the_pivotable_list_is_served_and_names_the_parameter_each_field_uses(server):
    st, out, _ = server.request("GET", f"{A}/flows/pivotable")
    assert st == 200, out
    fields = {f["field"]: f for f in out["fields"]}
    assert {"src_ip", "dst_ip", "src_port", "dst_port", "proto", "app_proto", "state", "capture_id"} <= set(fields), fields
    for f in out["fields"]:
        assert f["label"].strip() and f["param"] == f["field"], f
    # the fields this build has no data for are absent, and the response says why rather than leaving a reader to guess
    assert not {"asn", "ja3", "ja4", "country"} & set(fields), fields
    assert "ASN" in out["note"] and "JA3" in out["note"], out["note"]


def test_every_advertised_pivot_filters_the_flows_it_names(server, scenario_dir: Path):
    """Walk the list the API serves: for each field, take a value from a real flow and prove the filter returns only it."""
    _capture(server, scenario_dir)
    base = server.request("GET", f"{A}/flows?page_size=50")[1]["items"]
    assert base, "the scenario has to produce flows for this test to mean anything"
    advertised = {f["field"] for f in server.request("GET", f"{A}/flows/pivotable")[1]["fields"]}
    checked = 0
    for field in sorted(advertised):
        value = next((r[field] for r in base if r.get(field) not in (None, "")), None)
        if value is None:
            continue
        st, out, _ = server.request("GET", f"{A}/flows?{field}={value}&page_size=50")
        assert st == 200, (field, out)
        assert out["items"], f"pivot on {field}={value} returned nothing, so the advertised field does not filter"
        assert all(str(r[field]) == str(value) for r in out["items"]), (field, value, out["items"][0])
        assert out["total"] <= server.request("GET", f"{A}/flows?page_size=1")[1]["total"]
        checked += 1
    assert checked >= 6, f"only {checked} fields were exercised; the list has to be walked, not sampled"


def test_a_pivot_on_the_source_port_is_a_field_of_its_own(server, scenario_dir: Path):
    """src_port was the one field the flow list could not filter on: the pivot list would have been a lie about it."""
    _capture(server, scenario_dir)
    rows = server.request("GET", f"{A}/flows?page_size=50")[1]["items"]
    src = next((r["src_port"] for r in rows if r.get("src_port")), None)
    assert src is not None
    out = server.request("GET", f"{A}/flows?src_port={src}&page_size=50")[1]
    assert out["items"] and all(r["src_port"] == src for r in out["items"]), out["items"][:3]


def test_an_unknown_field_is_not_advertised_and_filters_nothing(server, scenario_dir: Path):
    """A parameter the API does not handle must not silently return everything as if it had filtered."""
    _capture(server, scenario_dir)
    advertised = {f["field"] for f in server.request("GET", f"{A}/flows/pivotable")[1]["fields"]}
    assert "asn" not in advertised
    out = server.request("GET", f"{A}/flows?asn=15169&page_size=50")[1]
    # an unknown parameter is ignored by the flow list, which is why it must never be advertised as a pivot: the caller
    # would believe the rows were filtered
    assert out["total"] == server.request("GET", f"{A}/flows?page_size=1")[1]["total"], "an unknown parameter must not look like a filter"
