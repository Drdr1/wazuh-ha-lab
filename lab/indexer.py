"""Read-only views of the indexer cluster used by every script."""
from .common import ApiError

ALERTS = "wazuh-alerts-*"
SHARD_LIMIT_KEY = "cluster.max_shards_per_node"
SHARD_LIMIT_PHRASE = "maximum shards open"


def health(c):
    return c.call("GET", "/_cluster/health")[1]


def shard_limit(c):
    """Return the per-node limit, the data node count and the cluster limit."""
    _, s = c.call("GET", "/_cluster/settings?include_defaults=true&flat_settings=true")
    per_node, source = None, None
    for scope in ("transient", "persistent", "defaults"):
        value = (s.get(scope) or {}).get(SHARD_LIMIT_KEY)
        if value is not None:
            per_node, source = int(value), scope
            break
    if per_node is None:
        per_node, source = 1000, "assumed default"
    nodes = int(health(c)["number_of_data_nodes"])
    return {"per_node": per_node, "data_nodes": nodes, "cluster_limit": per_node * nodes, "source": source}


def open_shards(h):
    return int(h["active_shards"]) + int(h["unassigned_shards"]) + int(h.get("initializing_shards", 0))


def cat_indices(c, pattern):
    status, rows = c.call(
        "GET",
        f"/_cat/indices/{pattern}?format=json&h=index,health,status,pri,rep,docs.count,store.size",
        allow=(404,),
    )
    if status == 404 or not isinstance(rows, list):
        return []
    return sorted(rows, key=lambda r: r["index"])


def disk(c):
    _, rows = c.call("GET", "/_cat/allocation?format=json&h=node,shards,disk.percent,disk.used,disk.avail")
    return [r for r in rows if r.get("node") and r.get("node") != "UNASSIGNED"]


def read_only_indices(c, pattern="*"):
    status, s = c.call("GET", f"/{pattern}/_settings/index.blocks.*?flat_settings=true", allow=(403, 404))
    if status == 403 and pattern == "*":
        # The security plugin can refuse a wildcard that touches its own
        # system index. Fall back to the indices this lab cares about.
        return read_only_indices(c, "wazuh-*")
    if status != 200 or not isinstance(s, dict):
        return []
    blocked = []
    for name, body in s.items():
        settings = body.get("settings", {})
        if settings.get("index.blocks.read_only_allow_delete") == "true" or settings.get("index.blocks.read_only") == "true":
            blocked.append(name)
    return sorted(blocked)


def ism_policy(c, policy_id):
    status, body = c.call("GET", f"/_plugins/_ism/policies/{policy_id}", allow=(404,))
    return None if status == 404 else body


def snapshot(c, label):
    h = health(c)
    limit = shard_limit(c)
    alerts = cat_indices(c, ALERTS)
    used = open_shards(h)
    return {
        "label": label,
        "cluster_name": h.get("cluster_name"),
        "status": h["status"],
        "nodes": h["number_of_nodes"],
        "data_nodes": h["number_of_data_nodes"],
        "unassigned_shards": h["unassigned_shards"],
        "open_shards": used,
        "shard_limit": limit,
        "shard_usage_percent": round(100.0 * used / limit["cluster_limit"], 1) if limit["cluster_limit"] else None,
        "alert_indices": len(alerts),
        "alert_index_names": [r["index"] for r in alerts],
        "zero_replica_wazuh_indices": [r["index"] for r in cat_indices(c, "wazuh-*") if str(r.get("rep")) == "0"],
        "read_only_indices": read_only_indices(c),
        "disk": disk(c),
    }


def is_shard_limit_error(body):
    return SHARD_LIMIT_PHRASE in str(body)


def create_index(c, name, shards, replicas):
    """Return (created, status, body). A shard-limit rejection is not raised."""
    status, body = c.call(
        "PUT",
        f"/{name}",
        body={"settings": {"index": {"number_of_shards": shards, "number_of_replicas": replicas}}},
        allow=(400,),
    )
    if status == 400 and "resource_already_exists_exception" in str(body):
        return True, status, body
    if status == 400 and not is_shard_limit_error(body):
        raise ApiError(status, body, name)
    return status in (200, 201), status, body
