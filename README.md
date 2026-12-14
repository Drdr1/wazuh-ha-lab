# wazuh-ha-lab

A Wazuh cluster in high availability, broken on purpose and then fixed, with
the evidence recorded.

The cluster is three indexer nodes, a manager master and a manager worker, the
dashboard and the agent load balancer. The lab does four things to it:

1. **Reproduces an indexer data-management failure.** Daily alert indices pile
   up with no retention until the cluster hits its shard limit. The next daily
   index cannot be created and new alerts are rejected.
2. **Fixes it and keeps it fixed.** Expired indices are deleted, a retention
   policy is installed and attached, every Wazuh index gets a replica, and the
   next daily index is created and written to again.
3. **Runs a failure drill.** One indexer node is stopped, then one manager
   node. The drill records whether reads and writes continue and how long the
   cluster takes to heal.
4. **Checks the health of Wazuh itself.** Wazuh alerts on the hosts it
   watches. This check alerts on Wazuh: cluster status, missing nodes, shard
   capacity, disk, read-only indices, missing replicas, missing retention,
   manager cluster membership and disconnected agents.

The recorded run is in [`evidence/SUMMARY.md`](evidence/SUMMARY.md), built from
the JSON files next to it.

## Run it

You need Linux with Docker and Docker Compose v2, Python 3.8 or later, and
8 GB of free RAM.

```bash
./setup.sh        # clone Wazuh's multi-node deployment at v4.14.11, create certificates, start it
make evidence     # break it, check it, fix it, check it again, run the drill
./teardown.sh     # stop it and delete the volumes
```

`make evidence` takes a few minutes. Each step can also be run alone:
`make reproduce`, `make fix`, `make drill`, `make check`.

## What each step does

### The failure (`lab/reproduce.py`)

An indexer cluster refuses to create an index once the shards already open
would exceed `cluster.max_shards_per_node` times the number of data nodes. The
default is 1000 per node. A Wazuh cluster creates a new alerts index every
day, so without retention it reaches that number after some months. The
symptom is that alerts stop arriving one morning while every service still
shows as running.

Waiting months is not practical, so the lab lowers the limit to just above
what the cluster already holds, then creates dated alert indices
(`wazuh-alerts-4.x-YYYY.MM.DD`) until the cluster refuses one. It then tries
to create tomorrow's index and records the error the indexer returns.

### The fix (`lab/fix.py`)

- Deletes alert indices older than the retention period, by the date in the
  index name. This frees shards at once.
- Installs an index state management policy, `wazuh-alerts-retention`, that
  deletes alert indices past the retention age, and attaches it to the
  indices that already exist. New indices pick it up from the policy's index
  pattern.
- Restores the shard limit to its default. Raising the limit is the common
  quick fix and it only postpones the same failure.
- Gives every `wazuh-*` index one replica. An index with no replica on a
  multi-node cluster is lost, at least for a while, when its node goes down.
- Creates tomorrow's index and writes a document to it, to prove ingestion
  works again.

The policy ages indices by their creation time. The lab's flood indices were
all created minutes ago under old dates, which is why the immediate cleanup
goes by the date in the name.

### The drill (`lab/drill.py`)

Stops `wazuh3.indexer`, waits for the cluster to notice, writes a document and
reads it back while the node is down, lists any index that went red, restarts
the node and times the return to green. Then stops `wazuh.worker`, waits for
the master to report it gone, restarts it and times the rejoin.

The drill fails if a write or read fails, or if any index goes red. Run it
before `make fix` and it shows which indices have no replica.

### The health check (`lab/healthcheck.py`)

Exits 0, 1 or 2 for ok, warning or critical, so it can run from cron, a
systemd timer or a monitoring system. With `--webhook URL` it posts the
problems to a chat webhook.

```
*/5 * * * * cd /opt/wazuh-ha-lab && python3 -m lab.healthcheck --webhook https://hooks.example/...
```

The thresholds are arguments: `--shard-warn`, `--shard-crit`, `--disk-warn`,
`--disk-crit`, `--expect-indexers`, `--expect-managers`.

## Single points of failure in the reference deployment

Reading Wazuh's multi-node compose file at v4.14.11, three things are not
highly available even though the cluster is:

- The worker manager sends its alerts to `wazuh1.indexer` only. The master
  lists all three indexer nodes.
- The dashboard talks to `wazuh1.indexer` only.
- Port 9200 is published from `wazuh1.indexer` only, so anything outside
  Docker reaches the cluster through that one node.

This is why the drill stops `wazuh3.indexer` and not `wazuh1.indexer`. On a
production cluster each of those should list every indexer node or go through
a load balancer.

A Wazuh manager cluster also has exactly one master. If it stops, the workers
keep receiving agent events, but agent enrolment and configuration sync wait
until it is back.

## What is tested, and how

- `make test` runs 19 unit tests against a small in-memory stand-in for the
  indexer and Wazuh APIs (`tests/fake.py`). They check the scripts' logic:
  which indices get deleted, that the policy is installed and attached, the
  order of operations in the fix, each health check, the drill's pass and fail
  conditions, and that the scripts refuse to run against a non-local cluster.
- The stand-in encodes this repo's reading of those APIs. It does not prove
  the scripts work against a real cluster. The recorded run in `evidence/`
  does that, and the `full-run` workflow repeats it on a clean machine.

## Limits

- This is a lab. The scripts lower a cluster limit and delete indices, so they
  refuse any indexer URL that is not localhost unless `--force` is given.
- The lab uses the default passwords from Wazuh's Docker deployment and does
  not verify the TLS chain unless `INDEXER_CA` points at the lab's root CA.
- The failure is reached by lowering the limit, not by months of real data.
  The error and the fix are the same; the scale is not.
- The health check is a script. It does not replace a metrics system, and it
  reports only what the indexer and Wazuh APIs expose.

## Configuration

| Variable | Default |
|---|---|
| `WAZUH_TAG` | `v4.14.11` |
| `INDEXER_URL` | `https://localhost:9200` |
| `INDEXER_USER` / `INDEXER_PASS` | the deployment's defaults |
| `INDEXER_CA` | not set |
| `WAZUH_API_URL` | `https://localhost:55000` |
| `WAZUH_API_USER` / `WAZUH_API_PASS` | the deployment's defaults |
| `LAB_COMPOSE_DIR` | `upstream/wazuh-docker/multi-node` |

## Licence

The lab code is MIT licensed. Wazuh's Docker deployment is cloned by
`setup.sh` at run time and is not part of this repository.
