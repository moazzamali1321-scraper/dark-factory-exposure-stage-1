"""The HTTP contract: callers, validation, check order, records, exposures, summary,
retries (spec §3 to §12)."""
import unittest

from helpers import A1, FEED, OPS, RESET, SCANNER, T1, T2, ServiceCase


class Health(ServiceCase):
    def test_health_needs_no_token(self):
        self.assertEqual(self.call("GET", "/health")[0], 200)

    def test_unknown_route(self):
        self.error(self.get("/nothing"), 404, "not_found")


class Reset(ServiceCase):
    def test_invalid_reset_changes_nothing(self):
        bad = [
            {**RESET, "extra": 1},
            {**RESET, "teams": [{"team_id": "t1", "token": FEED}]},          # token reused
            {**RESET, "deployments": [{"deployment_id": "d9", "team_id": "zz",
                                       "criticality": 3, "windows": [0]}]},
            {**RESET, "deployments": [{"deployment_id": "d9", "team_id": "t1",
                                       "criticality": 6, "windows": [0]}]},
            {**RESET, "deployments": [{"deployment_id": "d9", "team_id": "t1",
                                       "criticality": 3, "windows": []}]},
            {**RESET, "deployments": [{"deployment_id": "d9", "team_id": "t1",
                                       "criticality": 3, "windows": [1, 1]}]},
            {**RESET, "deployments": [{"deployment_id": "d9", "team_id": "t1",
                                       "criticality": 3, "windows": [7]}]},
            {**RESET, "ops_token": ""},
            {k: v for k, v in RESET.items() if k != "feed_token"},
        ]
        for body in bad:
            self.error(self.call("POST", "/_test/reset", body=body), 422, "validation_failed")
        self.error(self.call("POST", "/_test/reset", raw=b"{not json"), 422,
                   "validation_failed")
        self.ok(self.get("/deployments/d1"))

    def test_reset_clears_everything(self):
        self.release("libz", "1.0.0", day=5)
        self.ok(self.call("POST", "/_test/reset", body=RESET), 204)
        self.assertEqual(self.ok(self.get("/summary"))["day"], 0)
        self.ok(self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}),
                201)


class Callers(ServiceCase):
    def test_missing_and_unknown_token(self):
        self.error(self.call("GET", "/summary"), 401, "unauthenticated")
        self.error(self.get("/summary", "nope"), 401, "unauthenticated")
        self.error(self.call("POST", "/releases", None, {"package": "a", "version": "1.0.0",
                                                         "day": 0}, "k"), 401,
                   "unauthenticated")

    def test_forbidden(self):
        self.error(self.get("/summary", FEED), 403, "forbidden")
        self.error(self.get("/summary", T1), 403, "forbidden")
        self.error(self.post("/releases", OPS, {"package": "a", "version": "1.0.0", "day": 0}),
                   403, "forbidden")
        self.error(self.post("/plans", FEED, {"day": 0, "slots": 1}), 403, "forbidden")
        self.error(self.post("/deployments/d1/scans", OPS, {"day": 0, "packages": []}),
                   403, "forbidden")
        self.error(self.get("/advisories/A1", FEED), 403, "forbidden")
        self.error(self.get("/exposures", SCANNER), 403, "forbidden")

    def test_team_sees_own_deployments_only(self):
        self.ok(self.get("/deployments/d1", T1))
        self.error(self.get("/deployments/d3", T1), 404, "not_found")
        self.error(self.get("/deployments/nope", OPS), 404, "not_found")
        self.error(self.get("/exposures?deployment_id=d3", T1), 404, "not_found")

    def test_check_order_token_role_path_body(self):
        # forbidden beats an unknown path id and a bad body
        self.error(self.post("/deployments/nope/scans", FEED, {"bad": 1}), 403, "forbidden")
        # unknown path id beats a bad body
        self.error(self.post("/deployments/nope/scans", SCANNER, {"bad": 1}), 404, "not_found")
        self.error(self.post("/advisories/nope/exploited", FEED, {"bad": 1}), 404, "not_found")


class Tokens(ServiceCase):
    def test_new_team_token(self):
        answer = self.ok(self.post("/tokens", OPS, {"team_id": "t1", "token": "new", "day": 2}))
        self.assertEqual(answer, {"token": {"team_id": "t1", "day": 2}})
        self.error(self.get("/deployments/d1", T1), 401, "unauthenticated")
        self.ok(self.get("/deployments/d1", "new"))

    def test_new_role_token(self):
        answer = self.ok(self.post("/tokens", OPS, {"role": "feed", "token": "f2", "day": 0}))
        self.assertEqual(answer, {"token": {"role": "feed", "day": 0}})
        self.error(self.post("/releases", FEED, {"package": "a", "version": "1.0.0", "day": 0}),
                   401, "unauthenticated")
        self.ok(self.post("/releases", "f2", {"package": "a", "version": "1.0.0", "day": 0}),
                201)

    def test_token_taken_includes_past_tokens(self):
        self.error(self.post("/tokens", OPS, {"team_id": "t1", "token": T2, "day": 0}),
                   409, "token_taken")
        self.error(self.post("/tokens", OPS, {"team_id": "t1", "token": OPS, "day": 0}),
                   409, "token_taken")
        self.ok(self.post("/tokens", OPS, {"team_id": "t1", "token": "x", "day": 0}))
        self.error(self.post("/tokens", OPS, {"team_id": "t2", "token": T1, "day": 0}),
                   409, "token_taken")

    def test_token_body(self):
        for body in ({"token": "x", "day": 0},
                     {"team_id": "t1", "role": "feed", "token": "x", "day": 0},
                     {"role": "ops", "token": "x", "day": 0},
                     {"feed": "x", "token": "x", "day": 0},
                     {"team_id": "t1", "token": "", "day": 0},
                     {"team_id": "t1", "token": "x"}):
            self.error(self.post("/tokens", OPS, body), 422, "validation_failed")
        self.error(self.post("/tokens", OPS, {"team_id": "t9", "token": "x", "day": 0}),
                   404, "not_found")

    def test_keys_survive_a_new_token(self):
        body = {"package": "a", "version": "1.0.0", "day": 0}
        first = self.post("/releases", FEED, body, key="same")
        self.ok(self.post("/tokens", OPS, {"role": "feed", "token": "f2", "day": 0}))
        self.assertEqual(self.post("/releases", "f2", body, key="same"), first)


class Releases(ServiceCase):
    def test_release(self):
        answer = self.ok(self.post("/releases", FEED,
                                   {"package": "libz", "version": "1.2.0", "day": 0}), 201)
        self.assertEqual(answer, {"release": {"package": "libz", "version": "1.2.0", "day": 0}})
        self.error(self.post("/releases", FEED, {"package": "libz", "version": "1.2.0",
                                                 "day": 0}), 409, "already_released")

    def test_invalid(self):
        for body in ({"package": "Libz", "version": "1.0.0", "day": 0},
                     {"package": "libz", "version": "1.0", "day": 0},
                     {"package": "libz", "version": "01.0.0", "day": 0},
                     {"package": "libz", "version": "1.0.0", "day": -1},
                     {"package": "libz", "version": "1.0.0", "day": 1.0},
                     {"package": "libz", "version": "1.0.0", "day": True},
                     {"package": "libz", "version": "1.0.0", "day": "1"},
                     {"package": "libz", "version": "1.0.0"},
                     {"package": "libz", "version": "1.0.0", "day": 0, "x": 1},
                     ["libz"]):
            self.error(self.post("/releases", FEED, body), 422, "validation_failed")


class Advisories(ServiceCase):
    def test_publish_and_read(self):
        answer = self.ok(self.post("/advisories", FEED, A1), 201)
        want = {"advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
                "likelihood": 100, "published_day": 0, "exploited_day": None}
        self.assertEqual(answer, {"advisory": want})
        self.assertEqual(self.ok(self.get("/advisories/A1")), {"advisory": want})
        self.error(self.post("/advisories", FEED, A1), 409, "already_exists")
        self.error(self.get("/advisories/A9"), 404, "not_found")

    def test_exploited(self):
        self.ok(self.post("/advisories", FEED, A1), 201)
        answer = self.ok(self.post("/advisories/A1/exploited", FEED, {"day": 9}))
        self.assertEqual(answer["advisory"]["exploited_day"], 9)
        self.error(self.post("/advisories/A1/exploited", FEED, {"day": 9}), 409,
                   "already_exploited")
        self.error(self.post("/advisories/A1/exploited", FEED, {"day": 9, "x": 1}), 422,
                   "validation_failed")

    def test_invalid(self):
        bad_ranges = ([], [{"introduced": None, "fixed": None}] * 11,
                      [{"introduced": "1.2.0", "fixed": "1.2.0"}],
                      [{"introduced": "1.3.0", "fixed": "1.2.0"}],
                      [{"introduced": "1.0.0"}],
                      [{"introduced": "1.0.0", "fixed": None, "x": 1}],
                      [{"introduced": "1.0", "fixed": None}], "x")
        for ranges in bad_ranges:
            self.error(self.post("/advisories", FEED, {**A1, "ranges": ranges}), 422,
                       "validation_failed")
        for change in ({"severity": 101}, {"severity": -1}, {"likelihood": 1001},
                       {"advisory_id": "a/b"}, {"package": "-x"}, {"severity": 50.5}):
            self.error(self.post("/advisories", FEED, {**A1, **change}), 422,
                       "validation_failed")

    def test_open_ranges_and_bounds_accepted(self):
        self.ok(self.post("/advisories", FEED, {**A1, "ranges": [
            {"introduced": None, "fixed": None}] * 10, "severity": 0, "likelihood": 1000}), 201)


class Scans(ServiceCase):
    def test_scan_and_record(self):
        self.release("libz", "1.0.0")
        self.release("abc", "2.0.0")
        answer = self.scan("d1", {"libz": "1.0.0", "abc": "2.0.0"}, day=4)
        want = {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3],
                "packages": [{"package": "abc", "version": "2.0.0"},
                             {"package": "libz", "version": "1.0.0"}],
                "last_scan_day": 4}
        self.assertEqual(answer, {"deployment": want})
        self.assertEqual(self.ok(self.get("/deployments/d1", T1)), {"deployment": want})
        self.assertIsNone(self.ok(self.get("/deployments/d2"))["deployment"]["last_scan_day"])

    def test_empty_scan_runs_nothing(self):
        self.release("libz", "1.0.0")
        self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(self.scan("d1", {}, day=1)["deployment"]["packages"], [])

    def test_unknown_release_and_duplicates(self):
        self.release("libz", "1.0.0")
        self.error(self.post("/deployments/d1/scans", SCANNER, {
            "day": 0, "packages": [{"package": "libz", "version": "1.1.0"}]}), 409,
                   "unknown_release")
        self.error(self.post("/deployments/d1/scans", SCANNER, {
            "day": 0, "packages": [{"package": "libz", "version": "1.0.0"},
                                   {"package": "libz", "version": "1.0.0"}]}), 422,
                   "validation_failed")
        self.assertIsNone(self.ok(self.get("/deployments/d1"))["deployment"]["last_scan_day"])


class Changes(ServiceCase):
    def test_change(self):
        answer = self.ok(self.post("/deployments/d1/changes", OPS,
                                   {"day": 2, "criticality": 5, "windows": [1, 4]}))
        self.assertEqual(answer["deployment"]["criticality"], 5)
        self.assertEqual(answer["deployment"]["windows"], [1, 4])
        answer = self.ok(self.post("/deployments/d1/changes", OPS, {"day": 2, "windows": [6]}))
        self.assertEqual((answer["deployment"]["criticality"], answer["deployment"]["windows"]),
                         (5, [6]))

    def test_invalid(self):
        for body in ({"day": 2}, {"day": 2, "criticality": 0}, {"day": 2, "windows": []},
                     {"day": 2, "windows": [0, 0]}, {"day": 2, "criticality": 3, "x": 1}):
            self.error(self.post("/deployments/d1/changes", OPS, body), 422,
                       "validation_failed")

    def test_change_keeps_fix_by_and_moves_weight(self):
        self.release("libz", "1.0.0")
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(self.ok(self.get("/summary"))["risk"], 3 * 75)
        self.ok(self.post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 5}))
        self.assertEqual(self.ok(self.get("/summary"))["risk"], 5 * 75)
        self.assertEqual(self.exposures()["exposures"][0]["fix_by"], 30)


class Days(ServiceCase):
    def test_stale_time(self):
        self.release("libz", "1.0.0", day=5)
        self.error(self.post("/releases", FEED, {"package": "libz", "version": "1.1.0",
                                                 "day": 4}), 409, "stale_time")
        self.release("libz", "1.1.0", day=5)

    def test_refusals_do_not_raise_the_day(self):
        self.release("libz", "1.0.0", day=1)
        self.error(self.post("/releases", FEED, {"package": "libz", "version": "1.0.0",
                                                 "day": 9}), 409, "already_released")
        self.assertEqual(self.ok(self.get("/summary"))["day"], 1)
        self.release("libz", "1.1.0", day=2)

    def test_stale_before_state(self):
        self.release("libz", "1.0.0", day=5)
        self.error(self.post("/releases", FEED, {"package": "libz", "version": "1.0.0",
                                                 "day": 4}), 409, "stale_time")


class Exposures(ServiceCase):
    def setUp(self):
        super().setUp()
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.release("libz", version)

    def test_scan_opens_and_closes(self):
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"}, day=4)
        want = {"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                "version": "1.0.0", "opened_day": 4, "fix_by": 34, "exploited": False,
                "overdue": False}
        self.assertEqual(self.exposures(), {"exposures": [want], "has_more": False})
        self.scan("d1", {"libz": "1.1.0"}, day=5)       # still inside: same exposure
        self.assertEqual(self.exposures()["exposures"], [{**want, "version": "1.1.0"}])
        self.scan("d1", {"libz": "1.2.0"}, day=6)
        self.assertEqual(self.exposures()["exposures"], [])
        self.scan("d1", {"libz": "1.0.0"}, day=8)       # holds again: a new exposure
        self.assertEqual(self.exposures()["exposures"],
                         [{**want, "opened_day": 8, "fix_by": 38}])

    def test_publication_opens(self):
        self.scan("d1", {"libz": "1.1.0"}, day=2)
        self.scan("d2", {"libz": "1.2.0"}, day=2)
        self.ok(self.post("/advisories", FEED, {**A1, "day": 3, "severity": 95}), 201)
        rows = self.exposures()["exposures"]
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["fix_by"]) for r in rows],
                         [("d1", 3, 10)])

    def test_exploited_and_overdue(self):
        self.ok(self.post("/advisories", FEED, {**A1, "severity": 95}), 201)
        self.scan("d1", {"libz": "1.0.0"})
        self.ok(self.post("/advisories/A1/exploited", FEED, {"day": 7}))
        row = self.exposures()["exposures"][0]
        self.assertEqual((row["exploited"], row["overdue"]), (True, False))
        self.release("other", "1.0.0", day=8)
        row = self.exposures()["exposures"][0]
        self.assertTrue(row["overdue"])
        summary = self.ok(self.get("/summary"))
        self.assertEqual(summary, {"day": 8, "open_exposures": 1, "overdue": 1,
                                   "exploited_open": 1, "risk": 3 * 95 * 10 * 5})

    def test_order_paging_and_team_scope(self):
        for advisory_id in ("B", "A", "C"):
            self.ok(self.post("/advisories", FEED, {**A1, "advisory_id": advisory_id}), 201)
        for deployment_id in ("d3", "d1", "d2"):
            self.scan(deployment_id, {"libz": "1.0.0"})
        rows = self.exposures()["exposures"]
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in rows],
                         [(d, a) for d in ("d1", "d2", "d3") for a in ("A", "B", "C")])
        page = self.exposures(query="?limit=4")
        self.assertTrue(page["has_more"])
        self.assertEqual(len(page["exposures"]), 4)
        page = self.exposures(query="?limit=4&after=d2/A")
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]],
                         [("d2", "B"), ("d2", "C"), ("d3", "A"), ("d3", "B")])
        self.assertTrue(page["has_more"])
        page = self.exposures(query="?limit=500&after=d3/B")
        self.assertEqual(len(page["exposures"]), 1)
        self.assertFalse(page["has_more"])
        self.assertEqual(len(self.exposures(T1)["exposures"]), 6)
        self.assertEqual(len(self.exposures(T2)["exposures"]), 3)
        self.assertEqual(len(self.exposures(query="?deployment_id=d2")["exposures"]), 3)
        self.assertEqual(len(self.exposures(T1, "?deployment_id=d2")["exposures"]), 3)

    def test_query_validation(self):
        for query in ("?limit=0", "?limit=501", "?limit=x", "?limit=", "?limit=-1",
                      "?after=d1", "?after=d1/A/x", "?after=/A", "?after=d1/"):
            self.error(self.get(f"/exposures{query}"), 422, "validation_failed")
        self.error(self.get("/exposures?deployment_id=nope"), 404, "not_found")


class Retries(ServiceCase):
    def test_repeat_returns_first_response(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.post("/releases", FEED, body, key="r1")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.post("/releases", FEED, body, key="r1"), first)

    def test_repeat_of_refusal(self):
        self.release("libz", "1.0.0", day=3)
        body = {"package": "libz", "version": "1.0.0", "day": 3}
        first = self.post("/releases", FEED, body, key="r1")
        self.error(first, 409, "already_released")
        self.assertEqual(self.post("/releases", FEED, body, key="r1"), first)

    def test_repeat_before_stale_time(self):
        body = {"package": "libz", "version": "1.0.0", "day": 1}
        first = self.post("/releases", FEED, body, key="r1")
        self.release("libz", "2.0.0", day=5)
        self.assertEqual(self.post("/releases", FEED, body, key="r1"), first)

    def test_reuse(self):
        self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
                  key="r1")
        self.error(self.post("/releases", FEED, {"package": "libz", "version": "1.1.0",
                                                 "day": 0}, key="r1"), 409,
                   "idempotency_key_reuse")
        self.error(self.post("/advisories", FEED, A1, key="r1"), 409, "idempotency_key_reuse")

    def test_keys_are_per_caller(self):
        self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0},
                  key="r1")
        self.ok(self.post("/plans", OPS, {"day": 0, "slots": 1}, key="r1"), 201)

    def test_repeat_changes_nothing(self):
        self.release("libz", "1.0.0")
        body = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}
        first = self.post("/deployments/d1/scans", SCANNER, body, key="s")
        self.ok(self.post("/deployments/d1/scans", SCANNER, {"day": 1, "packages": []}))
        self.assertEqual(self.post("/deployments/d1/scans", SCANNER, body, key="s"), first)
        self.assertEqual(self.ok(self.get("/deployments/d1"))["deployment"]["packages"], [])

    def test_key_required(self):
        for key in (None, "", "x" * 201):
            self.error(self.call("POST", "/releases", FEED,
                                 {"package": "libz", "version": "1.0.0", "day": 0}, key),
                       422, "validation_failed")
        self.ok(self.call("POST", "/releases", FEED,
                          {"package": "libz", "version": "1.0.0", "day": 0}, "x" * 200), 201)

    def test_same_body_any_key_order(self):
        first = self.post("/releases", FEED, {"package": "a", "version": "1.0.0", "day": 0},
                          key="r")
        again = self.post("/releases", FEED, {"day": 0, "version": "1.0.0", "package": "a"},
                          key="r")
        self.assertEqual(first, again)


if __name__ == "__main__":
    unittest.main()
