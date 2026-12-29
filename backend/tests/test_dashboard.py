"""The Grafana dashboard is a deployment asset, and a panel that queries a metric the API does not emit shows nothing,
forever, without an error. So the check here is not "the JSON parses": it reads the live ``/api/v1/metrics`` output and
holds the dashboard's queries against the metric names actually emitted, in both directions.

What is not executed: nothing renders the dashboard in Grafana. There is no Grafana here, so what is verified is the
contract that makes a dashboard useful - every query names a real metric, every real metric has a panel, and the JSON
carries the fields Grafana needs to load it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DASHBOARD = ROOT / "deploy" / "grafana" / "netshield-dashboard.json"
A = "/api/v1"

# A metric reference inside a PromQL expression. Every metric this build exports starts with netshield_, so this cannot
# pick up a label value or a PromQL keyword.
METRIC_REF = re.compile(r"\bnetshield_[a-zA-Z0-9_]+")
SUMMARY_SUFFIXES = ("_count", "_sum")


def dashboard() -> dict:
    return json.loads(DASHBOARD.read_text())


def panel_targets(panels):
    """Yield (panel, target) for every query in the dashboard, including inside collapsed rows."""
    for panel in panels:
        for target in panel.get("targets") or []:
            if target.get("expr"):
                yield panel, target
        yield from panel_targets(panel.get("panels") or [])


def referenced_metrics() -> set[str]:
    return {name for _, target in panel_targets(dashboard()["panels"]) for name in METRIC_REF.findall(target["expr"])}


def emitted_metrics(server, scenario_dir) -> set[str]:
    """Scrape the endpoint the way Prometheus would on a working instance: analyse a capture first, so the findings and
    job gauges have label values to export (a gauge built from a GROUP BY over an empty table exports no series at all),
    and serve one plain request so the counter and the latency summary have a sample."""
    server.analyze_file(scenario_dir / "10_mixed.pcap")
    server.request("GET", f"{A}/version")
    object.__setattr__(server.app.state.svc.settings, "metrics_public", True)
    status, body, _ = server.request("GET", f"{A}/metrics")
    assert status == 200, body
    text = body.decode() if isinstance(body, bytes) else str(body)
    names: set[str] = set()
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        name = line.split("{")[0].split(" ")[0]
        # A summary exports <name>_count and <name>_sum alongside its quantiles; they belong to the base metric.
        for suffix in SUMMARY_SUFFIXES:
            if name.endswith(suffix):
                name = name[: -len(suffix)]
        names.add(name)
    assert names, "the metrics endpoint returned no series; a dashboard check against an empty scrape proves nothing"
    # The two gauges built from GROUP BY queries only exist once there is a row to group; say so rather than letting the
    # coverage check pass over their absence.
    assert {"netshield_findings", "netshield_analysis_jobs"} <= names, (
        f"the seeded capture produced no findings or job rows, so the scrape is incomplete: {sorted(names)}"
    )
    return names


def test_every_panel_query_names_a_metric_the_endpoint_emits(server, scenario_dir):
    emitted = emitted_metrics(server, scenario_dir)
    referenced = referenced_metrics()
    assert referenced, "no panel queries any netshield_ metric, so the check below would prove nothing"
    for panel, target in panel_targets(dashboard()["panels"]):
        for name in METRIC_REF.findall(target["expr"]):
            assert name in emitted, (
                f"panel {panel.get('title')!r} queries {name}, which /api/v1/metrics does not emit "
                f"(emitted: {sorted(emitted)})"
            )


def test_every_emitted_metric_has_a_panel(server, scenario_dir):
    emitted = emitted_metrics(server, scenario_dir)
    missing = emitted - referenced_metrics()
    assert not missing, f"metrics exported but absent from the dashboard: {sorted(missing)}"


def test_the_dashboard_loads_as_grafana_json_with_one_prometheus_datasource():
    dash = dashboard()
    assert dash["uid"] == "netshield" and dash["title"] == "NetShield"
    assert dash["schemaVersion"] >= 30, "an older schema loads, but with the deprecated angular panels"
    assert dash["description"].strip(), "the dashboard must say what it does and does not show"

    datasources = dash["templating"]["list"]
    assert [d["name"] for d in datasources] == ["datasource"], "the datasource must be a variable, not a hard-coded UID"
    assert datasources[0]["type"] == "datasource" and datasources[0]["query"] == "prometheus"

    panels = dash["panels"]
    assert len(panels) >= 8
    ids = [p["id"] for p in panels]
    assert len(ids) == len(set(ids)), f"duplicate panel ids: {ids}"

    for panel, target in panel_targets(panels):
        assert panel.get("title"), "a panel with no title is unfindable on a wall display"
        assert panel.get("description"), f"panel {panel.get('title')!r} does not say what it reads"
        assert target.get("refId"), f"panel {panel.get('title')!r} has a query with no refId"
        source = target.get("datasource") or {}
        assert source.get("type") == "prometheus", f"panel {panel.get('title')!r} is not a Prometheus query"
        assert str(source.get("uid", "")).startswith("${"), (
            f"panel {panel.get('title')!r} pins a datasource UID; it must follow the dashboard variable"
        )


def test_no_two_panels_overlap_on_the_grid():
    cells: dict[tuple[int, int], int] = {}
    for panel in dashboard()["panels"]:
        grid = panel["gridPos"]
        assert grid["w"] > 0 and grid["h"] > 0
        assert grid["x"] + grid["w"] <= 24, f"panel {panel['id']} runs past the 24-column grid"
        for x in range(grid["x"], grid["x"] + grid["w"]):
            for y in range(grid["y"], grid["y"] + grid["h"]):
                assert (x, y) not in cells, f"panels {cells[(x, y)]} and {panel['id']} overlap at column {x}, row {y}"
                cells[(x, y)] = panel["id"]
