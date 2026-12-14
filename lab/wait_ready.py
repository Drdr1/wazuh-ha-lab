"""Wait until the lab cluster is up: three indexer nodes answering and
both managers joined."""
import argparse
import sys

from . import indexer as ix
from .common import indexer_client, wait_for, wazuh_api_client


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--indexers", type=int, default=3)
    p.add_argument("--managers", type=int, default=2)
    p.add_argument("--timeout", type=int, default=900)
    args = p.parse_args(argv)

    c = indexer_client()
    h, secs = wait_for(
        lambda: (lambda x: x if int(x["number_of_nodes"]) >= args.indexers and x["status"] in ("green", "yellow") else None)(ix.health(c)),
        args.timeout, interval=5, what="the indexer cluster")
    print(f"indexer cluster up after {secs}s: {h['number_of_nodes']} nodes, status {h['status']}")

    def managers():
        api = wazuh_api_client()
        items = api.call("GET", "/cluster/nodes")[1]["data"]["affected_items"]
        return items if len(items) >= args.managers else None

    items, secs = wait_for(managers, args.timeout, interval=10, what="the manager cluster")
    print(f"manager cluster up after {secs}s: " + ", ".join(f"{n['name']} ({n['type']})" for n in items))
    return 0


if __name__ == "__main__":
    sys.exit(main())
