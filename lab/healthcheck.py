"""Health check for the Wazuh platform itself.

Wazuh alerts on the hosts it watches. Nothing alerts on Wazuh unless you
build it, and a SIEM that has quietly stopped indexing is worse than no
SIEM. This check covers the indexer cluster and the manager cluster and
exits 0 (ok), 1 (warning) or 2 (critical), so it can run from cron, a
systemd timer or any monitoring system. With --webhook it also posts the
problems to a chat webhook.
"""
import argparse
import json
import sys
import urllib.request

from . import indexer as ix
from .common import ApiError, indexer_client, stamp, wazuh_api_client, write_evidence

OK, WARN, CRIT = "ok", "warning", "critical"
RANK = {OK: 0, WARN: 1, CRIT: 2}


def check(name, status, detail):
    return {"check": name, "status": status, "detail": detail}


def indexer_checks(c, expect_nodes, shard_warn, shard_crit, disk_warn, disk_crit):
    out = []
    h = ix.health(c)
    status = {"green": OK, "yellow": WARN, "red": CRIT}.get(h["status"], CRIT)
    out.append(check("indexer cluster status", status, f"status is {h['status']}"))

    nodes = int(h["number_of_nodes"])
    out.append(check("indexer nodes", OK if nodes >= expect_nodes else CRIT, f"{nodes} of {expect_nodes} nodes present"))

    unassigned = int(h["unassigned_shards"])
    out.append(check("unassigned shards", OK if unassigned == 0 else WARN, f"{unassigned} unassigned"))

    limit = ix.shard_limit(c)
    used = ix.open_shards(h)
    pct = 100.0 * used / limit["cluster_limit"] if limit["cluster_limit"] else 100.0
    level = CRIT if pct >= shard_crit else WARN if pct >= shard_warn else OK
    out.append(check("shard capacity", level, f"{used} of {limit['cluster_limit']} shards open ({pct:.0f}%)"))

    worst, worst_node = 0, None
    for row in ix.disk(c):
        try:
            p = int(row.get("disk.percent") or 0)
        except ValueError:
            continue
        if p >= worst:
            worst, worst_node = p, row.get("node")
    level = CRIT if worst >= disk_crit else WARN if worst >= disk_warn else OK
    out.append(check("indexer disk", level, f"fullest node {worst_node} at {worst}%"))

    blocked = ix.read_only_indices(c)
    out.append(check("read-only indices", CRIT if blocked else OK,
                     f"{len(blocked)} blocked" + (": " + ", ".join(blocked[:5]) if blocked else "")))

    if int(h["number_of_data_nodes"]) > 1:
        zero = [r["index"] for r in ix.cat_indices(c, "wazuh-*") if str(r.get("rep")) == "0"]
        out.append(check("replicas", WARN if zero else OK,
                         f"{len(zero)} wazuh indices have no replica" + (": " + ", ".join(zero[:5]) if zero else "")))

    policy = ix.ism_policy(c, "wazuh-alerts-retention")
    out.append(check("retention policy", OK if policy else WARN,
                     "wazuh-alerts-retention is installed" if policy else "no retention policy for alert indices"))
    return out


def manager_checks(api, expect_managers, disconnected_warn):
    out = []
    _, body = api.call("GET", "/cluster/nodes")
    nodes = body["data"]["affected_items"]
    names = ", ".join(sorted(f"{n['name']} ({n['type']})" for n in nodes))
    out.append(check("manager cluster nodes", OK if len(nodes) >= expect_managers else CRIT,
                     f"{len(nodes)} of {expect_managers} present: {names}"))
    if not any(n.get("type") == "master" for n in nodes):
        out.append(check("manager master", CRIT, "no master node reported"))

    _, body = api.call("GET", "/agents/summary/status")
    data = body.get("data", {})
    conn = data.get("connection", data)
    disconnected = int(conn.get("disconnected", 0))
    total = int(conn.get("total", 0))
    out.append(check("disconnected agents", WARN if disconnected > disconnected_warn else OK,
                     f"{disconnected} of {total} agents disconnected"))
    return out


def run(c, api_factory, args):
    checks = []
    try:
        checks += indexer_checks(c, args.expect_indexers, args.shard_warn, args.shard_crit, args.disk_warn, args.disk_crit)
    except (ApiError, OSError) as err:
        checks.append(check("indexer reachable", CRIT, f"indexer API failed: {err}"))
    if not args.skip_manager:
        try:
            checks += manager_checks(api_factory(), args.expect_managers, args.disconnected_warn)
        except (ApiError, OSError, KeyError) as err:
            checks.append(check("manager API reachable", CRIT, f"Wazuh API failed: {err}"))
    worst = max((c_["status"] for c_ in checks), key=RANK.get)
    return {"checked_at": stamp(), "overall": worst, "checks": checks}


def notify(webhook, result):
    problems = [c for c in result["checks"] if c["status"] != OK]
    if not problems:
        return False
    lines = [f"Wazuh platform health: {result['overall'].upper()}"]
    lines += [f"- [{c['status']}] {c['check']}: {c['detail']}" for c in problems]
    req = urllib.request.Request(webhook, data=json.dumps({"text": "\n".join(lines)}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    urllib.request.urlopen(req, timeout=15).read()
    return True


def parser():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--expect-indexers", type=int, default=3)
    p.add_argument("--expect-managers", type=int, default=2)
    p.add_argument("--shard-warn", type=float, default=80)
    p.add_argument("--shard-crit", type=float, default=95)
    p.add_argument("--disk-warn", type=int, default=75)
    p.add_argument("--disk-crit", type=int, default=85)
    p.add_argument("--disconnected-warn", type=int, default=0)
    p.add_argument("--skip-manager", action="store_true")
    p.add_argument("--webhook", help="chat webhook URL to post problems to")
    p.add_argument("--evidence", help="also write the result to evidence/<name>")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    result = run(indexer_client(), wazuh_api_client, args)
    for c in result["checks"]:
        print(f"[{c['status']:8}] {c['check']}: {c['detail']}")
    print(f"overall: {result['overall']}")
    if args.evidence:
        write_evidence(args.evidence, result)
    if args.webhook:
        notify(args.webhook, result)
    return RANK[result["overall"]]


if __name__ == "__main__":
    sys.exit(main())
