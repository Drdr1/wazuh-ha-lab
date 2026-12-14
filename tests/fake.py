"""A small in-memory stand-in for the indexer and Wazuh server APIs.

It models only what the lab scripts use, and it encodes this repo's
reading of those APIs. It checks the scripts' logic. It does not prove
the scripts work against a real cluster: the recorded run in evidence/
does that.
"""
import fnmatch
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class State:
    def __init__(self, data_nodes=3):
        self.data_nodes = data_nodes
        self.down = 0
        self.per_node_limit = None
        self.indices = {}
        self.policies = {}
        self.managed = {}
        self.docs = {}
        self.disk_percent = {f"wazuh{i}.indexer": 40 for i in range(1, data_nodes + 1)}
        self.managers = [{"name": "manager", "type": "master"}, {"name": "worker01", "type": "worker"}]
        self.managers_down = set()
        self.agents = {"active": 5, "disconnected": 0, "never_connected": 0, "pending": 0, "total": 5}
        self.calls = []

    def add(self, name, pri=3, rep=1, blocked=False):
        self.indices[name] = {"pri": pri, "rep": rep, "docs": 0, "blocked": blocked}

    @property
    def up(self):
        return self.data_nodes - self.down

    def limit(self):
        return (self.per_node_limit or 1000) * self.up

    def total_shards(self):
        return sum(i["pri"] * (1 + i["rep"]) for i in self.indices.values())

    def index_health(self, i):
        if self.down and i["rep"] == 0:
            return "red"
        if self.down and i["rep"] > 0:
            return "yellow"
        return "green"

    def health(self):
        unassigned = sum(i["pri"] * (min(i["rep"], self.down) if i["rep"] else (1 if self.down else 0))
                         for i in self.indices.values())
        states = {self.index_health(i) for i in self.indices.values()}
        status = "red" if "red" in states else "yellow" if "yellow" in states else "green"
        return {"cluster_name": "wazuh-cluster", "status": status, "number_of_nodes": self.up,
                "number_of_data_nodes": self.up, "active_shards": self.total_shards() - unassigned,
                "unassigned_shards": unassigned, "initializing_shards": 0, "relocating_shards": 0}


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n).decode() if n else ""

        def _route(self, method):
            url = urlparse(self.path)
            path, query = url.path, parse_qs(url.query)
            raw = self._body()
            state.calls.append((method, self.path))
            s = state

            # ---- Wazuh server API -------------------------------------
            if path == "/security/user/authenticate":
                return self._send(200, {"data": {"token": "fake-token"}})
            if path == "/cluster/nodes":
                items = [m for m in s.managers if m["name"] not in s.managers_down]
                return self._send(200, {"data": {"affected_items": items, "total_affected_items": len(items)}})
            if path == "/agents/summary/status":
                return self._send(200, {"data": {"connection": s.agents}})

            # ---- indexer API ------------------------------------------
            if path == "/_cluster/health":
                return self._send(200, s.health())
            if path == "/_cluster/settings":
                if method == "PUT":
                    persistent = json.loads(raw).get("persistent", {})
                    if "cluster.max_shards_per_node" in persistent:
                        v = persistent["cluster.max_shards_per_node"]
                        s.per_node_limit = None if v is None else int(v)
                    return self._send(200, {"acknowledged": True})
                body = {"persistent": {}, "transient": {}, "defaults": {"cluster.max_shards_per_node": "1000"}}
                if s.per_node_limit is not None:
                    body["persistent"]["cluster.max_shards_per_node"] = str(s.per_node_limit)
                return self._send(200, body)
            m = re.fullmatch(r"/_cat/indices/(.+)", path)
            if m:
                rows = [{"index": n, "health": s.index_health(i), "status": "open", "pri": str(i["pri"]),
                         "rep": str(i["rep"]), "docs.count": str(i["docs"]), "store.size": "1kb"}
                        for n, i in s.indices.items() if fnmatch.fnmatch(n, m.group(1))]
                return self._send(200, rows)
            if path == "/_cat/allocation":
                rows = [{"node": n, "shards": "10", "disk.percent": str(p), "disk.used": "1gb", "disk.avail": "9gb"}
                        for n, p in list(s.disk_percent.items())[: s.up]]
                if s.health()["unassigned_shards"]:
                    rows.append({"node": "UNASSIGNED", "shards": "3", "disk.percent": None})
                return self._send(200, rows)
            m = re.fullmatch(r"/_plugins/_ism/policies/([^/]+)", path)
            if m:
                pid = m.group(1)
                if method == "GET":
                    if pid not in s.policies:
                        return self._send(404, {"error": "not found"})
                    return self._send(200, s.policies[pid])
                if pid in s.policies and "if_seq_no" not in query:
                    return self._send(409, {"error": "version_conflict_engine_exception"})
                seq = s.policies.get(pid, {}).get("_seq_no", -1) + 1
                s.policies[pid] = {"_id": pid, "_seq_no": seq, "_primary_term": 1, "policy": json.loads(raw)["policy"]}
                return self._send(201 if seq == 0 else 200, s.policies[pid])
            m = re.fullmatch(r"/_plugins/_ism/add/(.+)", path)
            if m:
                pid = json.loads(raw)["policy_id"]
                hit = [n for n in s.indices if fnmatch.fnmatch(n, m.group(1))]
                for n in hit:
                    s.managed[n] = pid
                return self._send(200, {"updated_indices": len(hit), "failures": False, "failed_indices": []})
            if path == "/_bulk":
                lines = [json.loads(l) for l in raw.splitlines() if l.strip()]
                errors = False
                for action, doc in zip(lines[0::2], lines[1::2]):
                    name = action["index"]["_index"]
                    if name not in s.indices or s.indices[name]["blocked"]:
                        errors = True
                        continue
                    s.indices[name]["docs"] += 1
                return self._send(200, {"errors": errors, "items": []})
            m = re.fullmatch(r"/([^/_][^/]*)/_settings(/.*)?", path)
            if m:
                hit = {n: i for n, i in s.indices.items() if fnmatch.fnmatch(n, m.group(1))}
                if method == "PUT":
                    rep = json.loads(raw).get("index", {}).get("number_of_replicas")
                    if rep is not None:
                        extra = sum(i["pri"] * (int(rep) - i["rep"]) for i in hit.values())
                        if extra > 0 and s.total_shards() + extra > s.limit():
                            reason = (f"Validation Failed: 1: this action would add [{extra}] total shards, but this "
                                      f"cluster currently has [{s.total_shards()}]/[{s.limit()}] maximum shards open;")
                            return self._send(400, {"error": {"type": "validation_exception", "reason": reason}})
                        for i in hit.values():
                            i["rep"] = int(rep)
                    return self._send(200, {"acknowledged": True})
                return self._send(200, {n: {"settings": ({"index.blocks.read_only_allow_delete": "true"}
                                                         if i["blocked"] else {})} for n, i in hit.items()})
            m = re.fullmatch(r"/([^/_][^/]*)/_doc/([^/]+)", path)
            if m:
                name, doc_id = m.groups()
                if method == "PUT":
                    if s.index_health(s.indices[name]) == "red":
                        return self._send(503, {"error": "primary shard is not active"})
                    s.docs[(name, doc_id)] = json.loads(raw)
                    return self._send(201, {"result": "created"})
                found = (name, doc_id) in s.docs
                return self._send(200 if found else 404, {"found": found})
            m = re.fullmatch(r"/([^/_][^/]*)", path)
            if m:
                name = m.group(1)
                if method == "DELETE":
                    if name not in s.indices:
                        return self._send(404, {"error": "index_not_found_exception"})
                    del s.indices[name]
                    return self._send(200, {"acknowledged": True})
                if method == "PUT":
                    if name in s.indices:
                        return self._send(400, {"error": {"type": "resource_already_exists_exception"}, "status": 400})
                    cfg = json.loads(raw)["settings"]["index"]
                    new = cfg["number_of_shards"] * (1 + cfg["number_of_replicas"])
                    if s.total_shards() + new > s.limit():
                        reason = (f"Validation Failed: 1: this action would add [{new}] total shards, but this cluster "
                                  f"currently has [{s.total_shards()}]/[{s.limit()}] maximum shards open;")
                        return self._send(400, {"error": {"type": "validation_exception", "reason": reason}, "status": 400})
                    s.add(name, cfg["number_of_shards"], cfg["number_of_replicas"])
                    return self._send(200, {"acknowledged": True, "index": name})
            return self._send(404, {"error": f"fake has no route for {method} {path}"})

        def do_GET(self):
            self._route("GET")

        def do_PUT(self):
            self._route("PUT")

        def do_POST(self):
            self._route("POST")

        def do_DELETE(self):
            self._route("DELETE")

    return Handler


class FakeCluster:
    def __init__(self, **kwargs):
        self.state = State(**kwargs)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.state))
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
