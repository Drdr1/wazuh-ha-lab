"""Failure drill: take one indexer node and one manager node away and
record what the cluster does.

Indexer drill
  stop one indexer -> the cluster must keep answering, keep accepting
  writes and keep serving reads, then return to green by itself when the
  node comes back.

Manager drill
  stop the worker manager -> the master must report the loss, then the
  worker must rejoin by itself when it comes back.
"""
import argparse
import os
import subprocess
import sys

from . import indexer as ix
from .common import guard_lab, indexer_client, wait_for, wazuh_api_client, write_evidence

COMPOSE_DIR = os.environ.get("LAB_COMPOSE_DIR", "upstream/wazuh-docker/multi-node")
DRILL_INDEX = "lab-drill"


def compose(*args):
    subprocess.run(["docker", "compose", *args], cwd=COMPOSE_DIR, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)


def manager_nodes(api):
    _, body = api.call("GET", "/cluster/nodes")
    return sorted(f"{n['name']} ({n['type']})" for n in body["data"]["affected_items"])


def indexer_drill(c, service, run_compose=compose, timeout=300):
    expected = int(ix.health(c)["number_of_nodes"])
    c.call("PUT", f"/{DRILL_INDEX}", allow=(400,),
           body={"settings": {"index": {"number_of_shards": 1, "number_of_replicas": 1}}})
    wait_for(lambda: ix.health(c)["status"] == "green", timeout, what="green before the drill")
    before = ix.snapshot(c, "before-indexer-drill")

    run_compose("stop", service)
    _, detect = wait_for(lambda: int(ix.health(c)["number_of_nodes"]) == expected - 1, timeout,
                         what=f"{service} to leave the cluster")
    degraded = ix.snapshot(c, "one-indexer-down")
    red = [r["index"] for r in ix.cat_indices(c, "*") if r.get("health") == "red"]

    status, _ = c.call("PUT", f"/{DRILL_INDEX}/_doc/during-outage?refresh=true",
                       body={"note": "written while one indexer node was down"}, allow=(429, 500, 503))
    wrote = status in (200, 201)
    status, doc = c.call("GET", f"/{DRILL_INDEX}/_doc/during-outage", allow=(404, 500, 503))
    read_back = status == 200 and doc.get("found") is True

    run_compose("start", service)
    _, recover = wait_for(
        lambda: (lambda h: int(h["number_of_nodes"]) == expected and h["status"] == "green")(ix.health(c)),
        timeout, what="the cluster to return to green")
    after = ix.snapshot(c, "after-indexer-drill")
    c.call("DELETE", f"/{DRILL_INDEX}", allow=(404,))
    return {
        "stopped": service,
        "nodes_before": expected,
        "seconds_to_detect": detect,
        "status_while_down": degraded["status"],
        "unassigned_while_down": degraded["unassigned_shards"],
        "red_indices_while_down": red,
        "write_accepted_while_down": wrote,
        "read_served_while_down": read_back,
        "seconds_to_green_after_restart": recover,
        "status_after": after["status"],
        "passed": wrote and read_back and not red and after["status"] == "green",
        "before": before,
        "after": after,
    }


def manager_drill(api_factory, service, run_compose=compose, timeout=300):
    # One login for the whole drill: the API token lasts 15 minutes and
    # logging in on every poll would run into the API's rate limits.
    api = api_factory()
    before = manager_nodes(api)
    run_compose("stop", service)
    during, detect = wait_for(
        lambda: (lambda n: n if len(n) == len(before) - 1 else None)(manager_nodes(api)),
        timeout, what=f"{service} to leave the manager cluster")
    run_compose("start", service)
    after, rejoin = wait_for(
        lambda: (lambda n: n if len(n) == len(before) else None)(manager_nodes(api)),
        timeout, what=f"{service} to rejoin the manager cluster")
    return {
        "stopped": service,
        "nodes_before": before,
        "nodes_while_down": during,
        "seconds_to_detect": detect,
        "nodes_after": after,
        "seconds_to_rejoin": rejoin,
        "passed": after == before,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--indexer", default="wazuh3.indexer")
    p.add_argument("--manager", default="wazuh.worker")
    p.add_argument("--skip-manager", action="store_true")
    p.add_argument("--force", action="store_true")
    args = p.parse_args(argv)

    c = indexer_client()
    guard_lab(c.base, args.force)
    result = {"indexer": indexer_drill(c, args.indexer)}
    if not args.skip_manager:
        result["manager"] = manager_drill(wazuh_api_client, args.manager)
    result["passed"] = all(part["passed"] for part in result.values())
    write_evidence("04-failure-drill.json", result)

    i = result["indexer"]
    print(f"indexer: stopped {i['stopped']}; status {i['status_while_down']}, "
          f"write {'ok' if i['write_accepted_while_down'] else 'FAILED'}, "
          f"read {'ok' if i['read_served_while_down'] else 'FAILED'}, "
          f"red indices {len(i['red_indices_while_down'])}; green again after {i['seconds_to_green_after_restart']}s")
    if "manager" in result:
        m = result["manager"]
        print(f"manager: stopped {m['stopped']}; detected in {m['seconds_to_detect']}s, rejoined in {m['seconds_to_rejoin']}s")
    print("DRILL PASSED" if result["passed"] else "DRILL FAILED")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
