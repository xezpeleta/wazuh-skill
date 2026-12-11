#!/usr/bin/env python3
"""make_dashboard.py - build an importable Wazuh dashboard (OpenSearch Dashboards NDJSON) from a small spec.

Hand-writing saved objects is error-prone: visState / searchSourceJSON / panelsJSON are JSON
*strings inside JSON*, and every panel needs a matching entry in `references`. This script does
that bookkeeping so you only describe what to show.

Spec (JSON file or '-' for stdin):

{
  "title": "SSH overview",
  "description": "optional",
  "index_pattern_id": "wazuh-alerts-*",        # get the real id: wazuh_api.py dashboard find --type index-pattern
  "time_field": "timestamp",                    # 4.x alerts: timestamp
  "query": "rule.groups:sshd",                  # DQL applied to the whole dashboard (optional)
  "time_from": "now-24h",                       # default time range stored with the dashboard
  "panels": [
    {"type": "metric",    "title": "Failed logins"},
    {"type": "histogram", "title": "Failures over time", "split": "agent.name", "interval": "auto"},
    {"type": "line",      "title": "Alerts by level", "split": "rule.level"},
    {"type": "table",     "title": "Top source IPs", "field": "data.srcip", "size": 10, "then": "agent.name"},
    {"type": "pie",       "title": "Targeted users", "field": "data.dstuser", "size": 10},
    {"type": "bar",       "title": "Top rules", "field": "rule.description", "size": 10}
  ]
}

Every panel accepts an extra "query" (DQL), "width" (1-48, default 24) and "height" (default 15).
Object ids are derived from the titles (uuid5), so regenerating and importing with --overwrite
updates the dashboard instead of duplicating it.

Usage: make_dashboard.py spec.json [-o dashboard.ndjson]
Then:  wazuh_api.py dashboard import dashboard.ndjson --overwrite
"""
import argparse
import json
import sys
import uuid

NS = uuid.UUID("6f1c3c2e-3a51-4c0a-9d0e-7a2b1f3e9c11")
INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"


def oid(*parts):
    return str(uuid.uuid5(NS, "|".join(parts)))


def search_source(query):
    return json.dumps({"query": {"query": query or "", "language": "kuery"}, "filter": [],
                       "indexRefName": INDEX_REF})


def count_agg():
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}


def terms_agg(aid, field, size, schema):
    return {"id": aid, "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "orderBy": "1", "order": "desc", "size": size,
                       "otherBucket": False, "missingBucket": False}}


def date_agg(aid, field, interval):
    return {"id": aid, "enabled": True, "type": "date_histogram", "schema": "segment",
            "params": {"field": field, "useNormalizedOpenSearchInterval": True, "interval": interval,
                       "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}


def xy_params(chart, horizontal=False):
    cat_pos, val_pos = ("left", "bottom") if horizontal else ("bottom", "left")
    return {
        "type": chart,
        "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": cat_pos, "show": True,
                          "style": {}, "scale": {"type": "linear"},
                          "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": val_pos,
                       "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                       "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                       "title": {"text": "Count"}}],
        "seriesParams": [{"show": True, "type": "line" if chart == "line" else "histogram",
                          "mode": "normal" if chart == "line" else "stacked",
                          "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1",
                          "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
        "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [],
        "addTimeMarker": False, "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
    }


def vis_state(p, time_field):
    t = p["type"]
    title = p["title"]
    if t == "metric":
        return {"title": title, "type": "metric", "aggs": [count_agg()], "params": {
            "addTooltip": True, "addLegend": False, "type": "metric",
            "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                       "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 10000}],
                       "labels": {"show": True}, "invertColors": False,
                       "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "",
                                 "fontSize": 60}}}}
    if t in ("histogram", "line"):
        aggs = [count_agg(), date_agg("2", time_field, p.get("interval", "auto"))]
        if p.get("split"):
            aggs.append(terms_agg("3", p["split"], p.get("size", 5), "group"))
        return {"title": title, "type": t, "aggs": aggs, "params": xy_params(t)}
    if t == "bar":
        need(p, "field")
        aggs = [count_agg(), terms_agg("2", p["field"], p.get("size", 10), "segment")]
        return {"title": title, "type": "horizontal_bar", "aggs": aggs, "params": xy_params("histogram", True)}
    if t == "pie":
        need(p, "field")
        return {"title": title, "type": "pie",
                "aggs": [count_agg(), terms_agg("2", p["field"], p.get("size", 10), "segment")],
                "params": {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
                           "isDonut": True, "labels": {"show": False, "values": True, "last_level": True,
                                                       "truncate": 100}}}
    if t == "table":
        need(p, "field")
        aggs = [count_agg(), terms_agg("2", p["field"], p.get("size", 10), "bucket")]
        if p.get("then"):
            aggs.append(terms_agg("3", p["then"], p.get("then_size", 3), "bucket"))
        return {"title": title, "type": "table", "aggs": aggs, "params": {
            "perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
            "showTotal": False, "totalFunc": "sum", "percentageCol": ""}}
    sys.exit(f"error: unknown panel type '{t}' (metric, histogram, line, bar, pie, table)")


def need(p, key):
    if not p.get(key):
        sys.exit(f"error: panel '{p.get('title')}' of type {p['type']} needs \"{key}\"")


def build(spec):
    title = spec["title"]
    ip = spec.get("index_pattern_id", "wazuh-alerts-*")
    time_field = spec.get("time_field", "timestamp")
    objects, panels, refs = [], [], []
    x = y = 0
    row_h = 0
    for n, p in enumerate(spec["panels"]):
        if "title" not in p or "type" not in p:
            sys.exit(f"error: panel #{n} needs title and type")
        vid = oid(title, p["title"])
        objects.append({
            "type": "visualization", "id": vid,
            "attributes": {
                "title": p["title"], "description": "", "version": 1, "uiStateJSON": "{}",
                "visState": json.dumps(vis_state(p, time_field)),
                "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(p.get("query", ""))},
            },
            "references": [{"name": INDEX_REF, "type": "index-pattern", "id": ip}],
        })
        w = int(p.get("width", 12 if p["type"] == "metric" else 24))
        h = int(p.get("height", 8 if p["type"] == "metric" else 15))
        if x + w > 48:
            x, y, row_h = 0, y + row_h, 0
        # "version" is REQUIRED: the dashboard app runs migratePanelsTo730 ->
        # semver.coerce(panel.version) on open and crashes on null (dashboards
        # render empty; found on Wazuh 4.14 / OSD 2.19, 2026-12-11). Stamp the
        # target stack's version - spec key "panel_version", default 2.19.0
        # (get the real one with `wazuh_api.py dashboard version`).
        panels.append({"panelIndex": str(n + 1), "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n + 1)},
                       "embeddableConfig": {}, "version": spec.get("panel_version", "2.19.0"),
                       "panelRefName": f"panel_{n}"})
        refs.append({"name": f"panel_{n}", "type": "visualization", "id": vid})
        x += w
        row_h = max(row_h, h)
    dash = {
        "type": "dashboard", "id": oid(title),
        "attributes": {
            "title": title, "description": spec.get("description", ""), "hits": 0, "version": 1,
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "timeRestore": True, "timeFrom": spec.get("time_from", "now-24h"), "timeTo": spec.get("time_to", "now"),
            "refreshInterval": {"pause": True, "value": 0},
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                {"query": {"query": spec.get("query", ""), "language": "kuery"}, "filter": []})},
        },
        "references": refs,
    }
    return objects + [dash]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec")
    ap.add_argument("-o", "--output")
    a = ap.parse_args()
    spec = json.load(sys.stdin if a.spec == "-" else open(a.spec))
    nd = "\n".join(json.dumps(o, ensure_ascii=False) for o in build(spec)) + "\n"
    if a.output:
        open(a.output, "w").write(nd)
        print(f"wrote {len(spec['panels'])} visualization(s) + 1 dashboard -> {a.output}", file=sys.stderr)
    else:
        sys.stdout.write(nd)


if __name__ == "__main__":
    main()
