"""Shared fixtures: a service over a temporary directory, called in-process."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from exposure.service import Service  # noqa: E402  pylint: disable=wrong-import-position

FEED, SCANNER, OPS, T1, T2 = "feed-tok", "scan-tok", "ops-tok", "t1-tok", "t2-tok"

RESET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 1, "windows": [1]},
    ],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
}

A1 = {"advisory_id": "A1", "package": "libz",
      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
      "severity": 75, "likelihood": 100, "day": 0}


class ServiceCase(unittest.TestCase):
    """A fresh service per test, reset with `RESET`."""

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="exposure-test-")
        self.service = Service(self.directory)
        self.keys = 0
        status, _ = self.call("POST", "/_test/reset", body=RESET)
        self.assertEqual(status, 204)

    def tearDown(self):
        self.service.journal.close()
        shutil.rmtree(self.directory, ignore_errors=True)

    def restart(self):
        """A new service over the same directory, as after a container restart."""
        self.service.journal.close()
        self.service = Service(self.directory)

    def call(self, method, path, token=None, body=None, key=None, raw=None):
        """(status, JSON answer)."""
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        status, answer = self.service.handle(method, path, headers, data)
        return status, json.loads(json.dumps(answer)) if answer is not None else None

    def post(self, path, token, body, key=None):
        """POST with a fresh idempotency key unless one is given."""
        if key is None:
            self.keys += 1
            key = f"k{self.keys}"
        return self.call("POST", path, token, body, key)

    def get(self, path, token=OPS):
        """GET as `token`."""
        return self.call("GET", path, token)

    def ok(self, result, status=200):
        """The answer of a response that must have `status`."""
        self.assertEqual(result[0], status, result[1])
        return result[1]

    def error(self, result, status, code):
        """Assert a refusal."""
        self.assertEqual(result[0], status, result[1])
        self.assertEqual(result[1]["error"]["code"], code, result[1])
        self.assertIsInstance(result[1]["error"]["message"], str)

    def release(self, package, version, day=0):
        """Publish a release."""
        return self.ok(self.post("/releases", FEED,
                                 {"package": package, "version": version, "day": day}), 201)

    def scan(self, deployment_id, packages, day=0):
        """Report a scan: packages as {name: version}."""
        return self.ok(self.post(f"/deployments/{deployment_id}/scans", SCANNER, {
            "day": day, "packages": [{"package": p, "version": v}
                                     for p, v in packages.items()]}))

    def exposures(self, token=OPS, query=""):
        """GET /exposures."""
        return self.ok(self.get(f"/exposures{query}", token))
