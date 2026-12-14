"""Fix the failure reproduced by lab.reproduce, and make it stay fixed.

1. Delete alert indices older than the retention period (by the date in
   the index name), which frees shards immediately.
2. Install an index state management policy that deletes alert indices
   once they pass the retention age, and attach it to existing indices,
   so the cleanup is not a one-off.
3. Put the shard limit back to its default. Raising the limit is not a
   fix; the lab only lowered it to reach the failure quickly.
4. Give every wazuh-* index one replica when the cluster has more than
   one data node. With zero replicas, losing a node loses data.
5. Prove the next daily index can be created and written to again.
"""
import argparse
import datetime as dt
import sys

from . import indexer as ix
from .common import guard_lab, index_date, indexer_client, utc_now, wait_for, write_evidence
from .reproduce import index_name, synthetic_alerts

POLICY_ID = "wazuh-alerts-retention"


def retention_policy(days):
    return {
        "policy": {
            "description": f"Delete Wazuh alert indices older than {days} days",
            "default_state": "hot",
            "states": [
                {"name": "hot", "actions": [],
                 "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{days}d"}}]},
                {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
            ],
            "ism_template": [{"index_patterns": [ix.ALERTS], "priority": 100}],
        }
    }


def delete_expired(c, keep_days, today):
    cutoff = today - dt.timedelta(days=keep_days)
    deleted, kept = [], []
    for row in ix.cat_indices(c, ix.ALERTS):
        day = index_date(row["index"])
        if day is not None and day < cutoff:
            c.call("DELETE", f"/{row['index']}")
            deleted.append(row["index"])
        else:
            kept.append(row["index"])
    return deleted, kept


def install_policy(c, days):
    existing = ix.ism_policy(c, POLICY_ID)
    path = f"/_plugins/_ism/policies/{POLICY_ID}"
    if existing:
        path += f"?if_seq_no={existing['_seq_no']}&if_primary_term={existing['_primary_term']}"
    c.call("PUT", path, body=retention_policy(days))
    # Indices that existed before the policy do not pick it up from the
    # template, so attach it explicitly. Already-managed indices return
    # a per-index failure, which is fine.
    _, attached = c.call("POST", f"/_plugins/_ism/add/{ix.ALERTS}", body={"policy_id": POLICY_ID}, allow=(400, 404))
    return {"policy_id": POLICY_ID, "min_index_age_days": days, "updated_existing": bool(existing), "attach_result": attached}


def add_replicas(c):
    if int(ix.health(c)["number_of_data_nodes"]) < 2:
        return []
    zero = [r["index"] for r in ix.cat_indices(c, "wazuh-*") if str(r.get("rep")) == "0"]
    for name in zero:
        c.call("PUT", f"/{name}/_settings", body={"index": {"number_of_replicas": 1}})
    return zero


def probe_next_daily_index(c, today):
    day = today + dt.timedelta(days=1)
    name = index_name(day)
    ok, status, body = ix.create_index(c, name, 3, 1)
    wrote = False
    if ok:
        _, res = c.call("POST", "/_bulk?refresh=true", ndjson=synthetic_alerts(name, day, 1), allow=(400,))
        wrote = isinstance(res, dict) and res.get("errors") is False
        c.call("DELETE", f"/{name}", allow=(404,))
    return {"index": name, "created": ok, "document_written": wrote, "http_status": status, "error": None if ok else body}


def run(c, keep_days=3, policy_days=90, today=None, green_timeout=180):
    today = today or utc_now().date()
    before = ix.snapshot(c, "before-fix")
    deleted, kept = delete_expired(c, keep_days, today)
    policy = install_policy(c, policy_days)
    # Restore the limit before adding replicas: a replica increase is
    # checked against the shard limit just like a new index.
    c.call("PUT", "/_cluster/settings", body={"persistent": {ix.SHARD_LIMIT_KEY: None}})
    replicas_added = add_replicas(c)
    probe = probe_next_daily_index(c, today)
    try:
        _, waited = wait_for(lambda: ix.health(c)["status"] == "green", green_timeout, what="green cluster")
    except TimeoutError:
        waited = None
    after = ix.snapshot(c, "after-fix")
    return {
        "before": before,
        "deleted_indices": deleted,
        "kept_alert_indices": kept,
        "lab_retention_days": keep_days,
        "ism_policy": policy,
        "replicas_added_to": replicas_added,
        "next_daily_index": probe,
        "seconds_to_green": waited,
        "after": after,
        "fixed": probe["created"] and probe["document_written"] and after["open_shards"] < before["open_shards"],
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--keep-days", type=int, default=3, help="lab retention for the immediate cleanup")
    p.add_argument("--policy-days", type=int, default=90, help="retention written into the ISM policy")
    p.add_argument("--force", action="store_true")
    args = p.parse_args(argv)

    c = indexer_client()
    guard_lab(c.base, args.force)
    result = run(c, keep_days=args.keep_days, policy_days=args.policy_days)
    write_evidence("03-after-fix.json", result)

    b, a = result["before"], result["after"]
    print(f"deleted {len(result['deleted_indices'])} expired indices; "
          f"shards {b['open_shards']} -> {a['open_shards']} "
          f"(limit {b['shard_limit']['cluster_limit']} -> {a['shard_limit']['cluster_limit']})")
    print(f"replicas added to {len(result['replicas_added_to'])} wazuh indices; cluster is {a['status']}")
    print("FIXED" if result["fixed"] else "NOT FIXED")
    return 0 if result["fixed"] else 1


if __name__ == "__main__":
    sys.exit(main())
