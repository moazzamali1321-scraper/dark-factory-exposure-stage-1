"""Restarts, torn journal writes, state transfer, and a real process killed hard while
answering concurrent requests (spec §2, §12, §13)."""
import concurrent.futures
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

from helpers import A1, FEED, OPS, RESET, SCANNER, ServiceCase

ROOT = os.path.join(os.path.dirname(__file__), "..")


class Restart(ServiceCase):
    def build(self):
        self.release("libz", "1.0.0")
        self.release("libz", "1.2.0")
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"}, day=2)
        self.ok(self.post("/tokens", OPS, {"role": "scanner", "token": "s2", "day": 2}))
        self.ok(self.post("/deployments/d2/changes", OPS, {"day": 3, "criticality": 1}))
        self.ok(self.post("/plans", OPS, {"day": 3, "slots": 4}, key="plan"), 201)

    def snapshot(self):
        return [self.get(p) for p in ("/summary", "/exposures", "/deployments/d1",
                                      "/deployments/d2", "/advisories/A1")]

    def test_everything_survives_restart(self):
        self.build()
        before = self.snapshot()
        replay = self.post("/plans", OPS, {"day": 3, "slots": 4}, key="plan")
        self.restart()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.post("/plans", OPS, {"day": 3, "slots": 4}, key="plan"), replay)
        self.error(self.post("/plans", OPS, {"day": 3, "slots": 4}), 409, "already_planned")
        self.error(self.post("/deployments/d1/scans", SCANNER, {"day": 3, "packages": []}),
                   401, "unauthenticated")
        self.error(self.post("/releases", FEED, {"package": "x", "version": "1.0.0",
                                                 "day": 2}), 409, "stale_time")

    def test_torn_tail_is_dropped(self):
        self.build()
        before = self.snapshot()
        with open(self.service.journal.path, "ab") as handle:
            handle.write(b'{"kind":"request","caller":"feed"')
        self.restart()
        self.assertEqual(self.snapshot(), before)
        self.release("late", "1.0.0", day=3)
        self.restart()
        self.ok(self.get("/summary"))


class Transfer(ServiceCase):
    def test_export_import_round_trip(self):
        self.release("libz", "1.0.0")
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"}, day=1)
        first = self.post("/plans", OPS, {"day": 1, "slots": 2}, key="p")
        document = self.ok(self.get("/_test/export"))
        before = [self.get(p) for p in ("/summary", "/exposures", "/deployments/d1")]
        self.ok(self.call("POST", "/_test/reset", body=RESET), 204)
        self.ok(self.call("POST", "/_test/import", body=document), 204)
        self.assertEqual([self.get(p) for p in ("/summary", "/exposures", "/deployments/d1")],
                         before)
        self.assertEqual(self.post("/plans", OPS, {"day": 1, "slots": 2}, key="p"), first)
        self.restart()
        self.assertEqual([self.get(p) for p in ("/summary", "/exposures", "/deployments/d1")],
                         before)

    def test_foreign_document_is_refused(self):
        self.release("libz", "1.0.0", day=4)
        document = self.ok(self.get("/_test/export"))
        tampered = json.loads(json.dumps(document))
        tampered["records"][-1]["effect"]["version"] = "9.9.9"
        for body in ({}, [], {"teams": []}, tampered, {**document, "format": "x"},
                     {**document, "extra": 1}):
            self.error(self.call("POST", "/_test/import", body=body), 422, "validation_failed")
        self.error(self.call("POST", "/_test/import", raw=b"nope"), 422, "validation_failed")
        self.assertEqual(self.ok(self.get("/summary"))["day"], 4)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Process(unittest.TestCase):
    """The real server: concurrent requests, then SIGKILL and a restart."""

    def start(self):
        env = {**os.environ, "PORT": str(self.port), "DATA_DIR": self.directory}
        self.process = subprocess.Popen(  # pylint: disable=consider-using-with
            [sys.executable, "-m", "exposure"], cwd=ROOT, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                if self.request("GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("the service did not start")

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="exposure-proc-")
        self.port = free_port()
        self.start()

    def tearDown(self):
        self.process.kill()
        self.process.wait()

    def request(self, method, path, token=None, body=None, key=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data,
                                     method=method)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        if key:
            req.add_header("Idempotency-Key", key)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                text = resp.read()
                return resp.status, json.loads(text) if text else None
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.loads(error.read())

    def test_concurrent_then_hard_kill(self):
        self.assertEqual(self.request("POST", "/_test/reset", body=RESET)[0], 204)
        jobs = [("POST", "/releases", FEED, {"package": f"p{i}", "version": "1.0.0", "day": 0},
                 f"k{i}") for i in range(50)]
        started = time.time()
        with concurrent.futures.ThreadPoolExecutor(50) as pool:
            results = list(pool.map(lambda job: self.request(*job), jobs))
        self.assertTrue(all(status == 201 for status, _ in results), results)
        self.assertLess(time.time() - started, 5)
        # the same key from 10 threads at once makes one release
        same = [("POST", "/releases", FEED, {"package": "same", "version": "1.0.0", "day": 0},
                 "dup")] * 10
        with concurrent.futures.ThreadPoolExecutor(10) as pool:
            results = list(pool.map(lambda job: self.request(*job), same))
        self.assertEqual({json.dumps(r) for r in results}, {json.dumps(results[0])})
        self.assertEqual(results[0][0], 201)
        self.process.send_signal(signal.SIGKILL if hasattr(signal, "SIGKILL")
                                 else signal.SIGTERM)
        self.process.wait()
        self.start()
        for i in range(50):
            status, _ = self.request("POST", "/releases", FEED,
                                     {"package": f"p{i}", "version": "1.0.0", "day": 0})
            # no key -> 422 shows the service is up; a retry with the key replays the 201
            self.assertEqual(status, 422)
            self.assertEqual(self.request(*jobs[i])[0], 201)
        status, answer = self.request("POST", "/releases", FEED,
                                      {"package": "p0", "version": "1.0.0", "day": 0}, "new")
        self.assertEqual((status, answer["error"]["code"]), (409, "already_released"))


if __name__ == "__main__":
    unittest.main()
