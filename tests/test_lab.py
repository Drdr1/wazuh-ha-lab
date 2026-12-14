import datetime as dt
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from lab import common, drill, fix, healthcheck, indexer as ix, reproduce, summary
from lab.common import Client
from tests.fake import FakeCluster

common.POLL_INTERVAL = 0.01
TODAY = dt.date(2026, 12, 14)


def baseline_cluster(fake):
    """What a fresh Wazuh cluster roughly holds: system indices plus
    today's alerts index with the default of zero replicas."""
    s = fake.state
    s.add(".opendistro_security", 1, 2)
    s.add("wazuh-alerts-4.x-2026.12.14", 3, 0)
    s.add("wazuh-monitoring-2026.50w", 1, 0)
    s.add("wazuh-statistics-2026.50w", 1, 0)
    return Client(fake.url, "admin", "pw")


class ReproduceAndFix(unittest.TestCase):
    def test_flood_reaches_the_shard_limit_and_blocks_the_next_daily_index(self):
        with FakeCluster() as fake:
            c = baseline_cluster(fake)
            r = reproduce.run(c, headroom_indices=10, today=TODAY)
            self.assertTrue(r["reproduced"])
            self.assertEqual(len(r["indices_created"]), 10)
            self.assertIn("maximum shards open", json.dumps(r["first_rejection"]["error"]))
            self.assertFalse(r["next_daily_index"]["created"])
            self.assertEqual(r["next_daily_index"]["index"], "wazuh-alerts-4.x-2026.12.15")
            self.assertGreaterEqual(r["after"]["shard_usage_percent"], 90)
            # synthetic alerts were written into the flood indices
            self.assertEqual(fake.state.indices["wazuh-alerts-4.x-2026.12.13"]["docs"], 20)

    def test_flood_is_idempotent_when_indices_already_exist(self):
        with FakeCluster() as fake:
            c = baseline_cluster(fake)
            reproduce.run(c, headroom_indices=4, today=TODAY)
            before = dict(fake.state.indices)
            r = reproduce.run(c, headroom_indices=0, today=TODAY)
            self.assertTrue(r["reproduced"])
            self.assertEqual(set(before), set(fake.state.indices))

    def test_fix_deletes_only_expired_dated_indices_and_restores_service(self):
        with FakeCluster() as fake:
            c = baseline_cluster(fake)
            reproduce.run(c, headroom_indices=10, today=TODAY)
            fake.state.add("wazuh-alerts-4.x-sample-no-date", 1, 1)
            r = fix.run(c, keep_days=3, policy_days=90, today=TODAY)

            self.assertTrue(r["fixed"])
            names = set(fake.state.indices)
            # kept: today, the three days inside retention, the undated index
            for day in ("12.14", "12.13", "12.12", "12.11"):
                self.assertIn(f"wazuh-alerts-4.x-2026.{day}", names)
            self.assertIn("wazuh-alerts-4.x-sample-no-date", names)
            self.assertNotIn("wazuh-alerts-4.x-2026.12.10", names)
            self.assertEqual(len(r["deleted_indices"]), 7)
            # system indices are never touched
            self.assertIn(".opendistro_security", names)
            self.assertIn("wazuh-monitoring-2026.50w", names)

            self.assertIsNone(fake.state.per_node_limit)
            self.assertEqual(r["after"]["shard_limit"]["cluster_limit"], 3000)
            self.assertTrue(r["next_daily_index"]["created"])
            self.assertTrue(r["next_daily_index"]["document_written"])
            self.assertNotIn("wazuh-alerts-4.x-2026.12.15", names)  # probe index removed

    def test_fix_installs_and_attaches_the_retention_policy(self):
        with FakeCluster() as fake:
            c = baseline_cluster(fake)
            fix.run(c, today=TODAY)
            policy = fake.state.policies[fix.POLICY_ID]["policy"]
            self.assertEqual(policy["states"][0]["transitions"][0]["conditions"]["min_index_age"], "90d")
            self.assertEqual(policy["ism_template"][0]["index_patterns"], ["wazuh-alerts-*"])
            self.assertEqual(fake.state.managed["wazuh-alerts-4.x-2026.12.14"], fix.POLICY_ID)
            # running it again updates the policy instead of failing on a conflict
            r = fix.run(c, policy_days=30, today=TODAY)
            self.assertTrue(r["ism_policy"]["updated_existing"])
            self.assertEqual(fake.state.policies[fix.POLICY_ID]["policy"]["states"][0]
                             ["transitions"][0]["conditions"]["min_index_age"], "30d")

    def test_fix_adds_replicas_only_on_a_multi_node_cluster(self):
        with FakeCluster() as fake:
            c = baseline_cluster(fake)
            r = fix.run(c, today=TODAY)
            self.assertIn("wazuh-alerts-4.x-2026.12.14", r["replicas_added_to"])
            self.assertEqual(fake.state.indices["wazuh-monitoring-2026.50w"]["rep"], 1)
            self.assertEqual(r["after"]["zero_replica_wazuh_indices"], [])
        with FakeCluster(data_nodes=1) as fake:
            c = baseline_cluster(fake)
            r = fix.run(c, today=TODAY)
            self.assertEqual(r["replicas_added_to"], [])
            self.assertEqual(fake.state.indices["wazuh-alerts-4.x-2026.12.14"]["rep"], 0)


    def test_fix_adds_replicas_even_when_the_lab_limit_left_no_room(self):
        # After the flood the cluster is at its limit. A replica increase is
        # checked against that limit, so the fix must restore it first.
        with FakeCluster() as fake:
            c = baseline_cluster(fake)
            reproduce.run(c, headroom_indices=10, today=TODAY)
            r = fix.run(c, keep_days=30, today=TODAY)  # nothing is old enough to delete
            self.assertEqual(r["deleted_indices"], [])
            self.assertEqual(fake.state.indices["wazuh-alerts-4.x-2026.12.14"]["rep"], 1)
            self.assertFalse(r["fixed"])  # shards did not go down, and the run says so


class Drill(unittest.TestCase):
    def _compose(self, fake):
        def run_compose(action, service):
            s = fake.state
            if "indexer" in service:
                s.down = 1 if action == "stop" else 0
            else:
                (s.managers_down.add if action == "stop" else s.managers_down.discard)("worker01")
        return run_compose

    def test_indexer_drill_passes_when_every_index_has_a_replica(self):
        with FakeCluster() as fake:
            c = baseline_cluster(fake)
            fix.run(c, today=TODAY)
            r = drill.indexer_drill(c, "wazuh3.indexer", run_compose=self._compose(fake), timeout=5)
            self.assertTrue(r["passed"])
            self.assertEqual(r["status_while_down"], "yellow")
            self.assertTrue(r["write_accepted_while_down"])
            self.assertTrue(r["read_served_while_down"])
            self.assertEqual(r["status_after"], "green")
            self.assertNotIn(drill.DRILL_INDEX, fake.state.indices)

    def test_indexer_drill_fails_and_names_the_red_indices_without_replicas(self):
        with FakeCluster() as fake:
            c = baseline_cluster(fake)  # wazuh indices still have zero replicas
            r = drill.indexer_drill(c, "wazuh3.indexer", run_compose=self._compose(fake), timeout=5)
            self.assertFalse(r["passed"])
            self.assertEqual(r["status_while_down"], "red")
            self.assertIn("wazuh-alerts-4.x-2026.12.14", r["red_indices_while_down"])

    def test_manager_drill_sees_the_worker_leave_and_rejoin(self):
        with FakeCluster() as fake:
            api = lambda: Client(fake.url, token="t")
            r = drill.manager_drill(api, "wazuh.worker", run_compose=self._compose(fake), timeout=5)
            self.assertTrue(r["passed"])
            self.assertEqual(r["nodes_while_down"], ["manager (master)"])
            self.assertEqual(len(r["nodes_after"]), 2)


class HealthCheck(unittest.TestCase):
    def _run(self, fake, extra=()):
        args = healthcheck.parser().parse_args(list(extra))
        c = Client(fake.url, "admin", "pw")
        result = healthcheck.run(c, lambda: Client(fake.url, token="t"), args)
        return result, {c_["check"]: c_ for c_ in result["checks"]}

    def test_healthy_cluster_is_ok(self):
        with FakeCluster() as fake:
            baseline_cluster(fake)
            fix.run(Client(fake.url, "admin", "pw"), today=TODAY)
            result, by = self._run(fake)
            self.assertEqual(result["overall"], "ok", by)

    def test_fresh_cluster_warns_about_replicas_and_missing_retention(self):
        with FakeCluster() as fake:
            baseline_cluster(fake)
            result, by = self._run(fake)
            self.assertEqual(result["overall"], "warning")
            self.assertEqual(by["replicas"]["status"], "warning")
            self.assertEqual(by["retention policy"]["status"], "warning")

    def test_flooded_cluster_is_critical_on_shard_capacity(self):
        with FakeCluster() as fake:
            c = baseline_cluster(fake)
            reproduce.run(c, today=TODAY)
            result, by = self._run(fake)
            self.assertEqual(result["overall"], "critical")
            self.assertEqual(by["shard capacity"]["status"], "critical")

    def test_lost_indexer_node_lost_manager_blocked_index_full_disk_and_agents(self):
        with FakeCluster() as fake:
            baseline_cluster(fake)
            s = fake.state
            s.down = 1
            s.managers_down.add("worker01")
            s.indices["wazuh-alerts-4.x-2026.12.14"]["blocked"] = True
            s.disk_percent["wazuh1.indexer"] = 91
            s.agents = {"active": 3, "disconnected": 2, "never_connected": 0, "pending": 0, "total": 5}
            result, by = self._run(fake)
            self.assertEqual(result["overall"], "critical")
            for name in ("indexer cluster status", "indexer nodes", "indexer disk", "read-only indices", "manager cluster nodes"):
                self.assertEqual(by[name]["status"], "critical", name)
            self.assertEqual(by["unassigned shards"]["status"], "warning")
            self.assertEqual(by["disconnected agents"]["status"], "warning")
            self.assertIn("91%", by["indexer disk"]["detail"])

    def test_unreachable_apis_are_critical_not_a_crash(self):
        args = healthcheck.parser().parse_args([])
        dead = Client("http://127.0.0.1:9", "a", "b", timeout=2)
        result = healthcheck.run(dead, lambda: (_ for _ in ()).throw(OSError("down")), args)
        self.assertEqual(result["overall"], "critical")
        self.assertEqual({c["check"] for c in result["checks"]}, {"indexer reachable", "manager API reachable"})

    def test_webhook_receives_only_the_problems(self):
        received = []

        class Hook(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            result = {"overall": "critical", "checks": [
                {"check": "a", "status": "ok", "detail": "fine"},
                {"check": "indexer nodes", "status": "critical", "detail": "2 of 3 nodes present"}]}
            self.assertTrue(healthcheck.notify(url, result))
            self.assertIn("indexer nodes", received[0]["text"])
            self.assertNotIn("fine", received[0]["text"])
            self.assertFalse(healthcheck.notify(url, {"overall": "ok", "checks": [result["checks"][0]]}))
            self.assertEqual(len(received), 1)
        finally:
            srv.shutdown()
            srv.server_close()


class Safety(unittest.TestCase):
    def test_guard_refuses_a_remote_cluster(self):
        os.environ.pop("LAB_FORCE", None)
        common.guard_lab("https://localhost:9200")
        common.guard_lab("https://127.0.0.1:9200")
        with self.assertRaises(SystemExit):
            common.guard_lab("https://siem.example.com:9200")
        common.guard_lab("https://siem.example.com:9200", force=True)

    def test_index_date_parsing(self):
        self.assertEqual(common.index_date("wazuh-alerts-4.x-2026.12.14"), TODAY)
        self.assertIsNone(common.index_date("wazuh-alerts-4.x-sample"))
        self.assertIsNone(common.index_date("wazuh-monitoring-2026.50w"))
        self.assertIsNone(common.index_date("wazuh-alerts-4.x-2026.13.45"))

    def test_unexpected_400_on_create_is_raised_not_swallowed(self):
        with FakeCluster() as fake:
            c = Client(fake.url, "admin", "pw")
            with self.assertRaises(common.ApiError):
                c.call("PUT", "/_nonsense/_route")


class Summary(unittest.TestCase):
    def test_summary_is_built_from_a_full_run(self):
        with tempfile.TemporaryDirectory() as tmp, FakeCluster() as fake:
            old = common.EVIDENCE
            common.EVIDENCE = summary.EVIDENCE = __import__("pathlib").Path(tmp)
            try:
                c = baseline_cluster(fake)
                flood = reproduce.run(c, today=TODAY)
                common.write_evidence("02-after-flood.json", {k: v for k, v in flood.items() if k != "baseline"})
                common.write_evidence("03-after-fix.json", fix.run(c, today=TODAY))
                text = summary.build()
                self.assertIn("Failure reproduced", text)
                self.assertIn("maximum shards open", text)
                self.assertIn("| Fixed | True |", text)
            finally:
                common.EVIDENCE = summary.EVIDENCE = old


if __name__ == "__main__":
    unittest.main()
