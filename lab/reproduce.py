"""Reproduce the classic indexer data-management failure.

A Wazuh indexer cluster creates a new alerts index every day. With no
retention policy the shards pile up until the cluster reaches
cluster.max_shards_per_node x data nodes. From then on the next daily
index cannot be created and new alerts are rejected.

The real limit is 1000 shards per node, which takes months to reach. The
lab lowers the limit to just above what the cluster already holds, then
creates dated alert indices until the cluster refuses the next one.
"""
import argparse
import datetime as dt
import json
import math
import sys

from . import indexer as ix
from .common import guard_lab, indexer_client, utc_now, write_evidence

PREFIX = "wazuh-alerts-4.x-"


def index_name(day):
    return PREFIX + day.strftime("%Y.%m.%d")


def synthetic_alerts(index, day, count):
    lines = []
    ts = dt.datetime(day.year, day.month, day.day, 12, 0, 0).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    for i in range(count):
        lines.append(json.dumps({"index": {"_index": index}}))
        lines.append(json.dumps({
            "timestamp": ts,
            "rule": {"id": "100001", "level": 3, "description": "wazuh-ha-lab synthetic alert"},
            "agent": {"id": "000", "name": "wazuh-ha-lab"},
            "manager": {"name": "wazuh-ha-lab"},
            "location": f"wazuh-ha-lab-{i}",
        }))
    return "\n".join(lines) + "\n"


def run(c, headroom_indices=10, shards=3, replicas=1, max_days=120, docs=20, today=None):
    today = today or utc_now().date()
    baseline = ix.snapshot(c, "baseline")
    per_index = shards * (1 + replicas)

    # Leave room for `headroom_indices` more daily indices, then stop.
    target = baseline["open_shards"] + headroom_indices * per_index
    per_node = max(1, math.ceil(target / baseline["data_nodes"]))
    c.call("PUT", "/_cluster/settings", body={"persistent": {ix.SHARD_LIMIT_KEY: per_node}})

    created, rejection = [], None
    for back in range(1, max_days + 1):
        day = today - dt.timedelta(days=back)
        name = index_name(day)
        ok, status, body = ix.create_index(c, name, shards, replicas)
        if not ok:
            rejection = {"index": name, "http_status": status, "error": body}
            break
        created.append(name)
        if docs:
            c.call("POST", "/_bulk", ndjson=synthetic_alerts(name, day, docs), allow=(400,))

    # What production sees next: tomorrow's index cannot be created.
    tomorrow = index_name(today + dt.timedelta(days=1))
    ok, status, body = ix.create_index(c, tomorrow, shards, replicas)
    next_day = {"index": tomorrow, "created": ok, "http_status": status, "error": None if ok else body}
    if ok:
        c.call("DELETE", f"/{tomorrow}", allow=(404,))

    after = ix.snapshot(c, "after-flood")
    return {
        "baseline": baseline,
        "lab_limit_per_node": per_node,
        "shards_per_daily_index": per_index,
        "indices_created": created,
        "first_rejection": rejection,
        "next_daily_index": next_day,
        "after": after,
        "reproduced": rejection is not None and not ok,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--headroom-indices", type=int, default=10)
    p.add_argument("--force", action="store_true", help="allow a non-local indexer URL")
    args = p.parse_args(argv)

    c = indexer_client()
    guard_lab(c.base, args.force)
    result = run(c, headroom_indices=args.headroom_indices)
    write_evidence("01-baseline.json", result["baseline"])
    write_evidence("02-after-flood.json", {k: v for k, v in result.items() if k != "baseline"})

    a = result["after"]
    print(f"created {len(result['indices_created'])} daily indices; "
          f"shards {a['open_shards']}/{a['shard_limit']['cluster_limit']} ({a['shard_usage_percent']}%)")
    if result["reproduced"]:
        print("REPRODUCED: the cluster refuses the next daily alerts index:")
        print("  " + json.dumps(result["next_daily_index"]["error"])[:300])
        return 0
    print("NOT REPRODUCED: the shard limit was never reached", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
