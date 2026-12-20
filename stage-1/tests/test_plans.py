"""Plans: rules 3 and 4 of spec §1, one plan a day, and the planner's choices (spec §10)."""
import random
import unittest

from helpers import A1, FEED, OPS, ServiceCase
from exposure import planner
from exposure.rules import inside, parse_version


class Plans(ServiceCase):
    def setUp(self):
        super().setUp()
        for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.release("libz", version)

    def plan(self, day, slots):
        return self.ok(self.post("/plans", OPS, {"day": day, "slots": slots}), 201)["plan"]

    def test_plan_closes_exposure(self):
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"})
        plan = self.plan(0, 12)
        self.assertEqual(plan["day"], 0)
        self.assertEqual(plan["slots"], 12)
        self.assertEqual(len(plan["upgrades"]), 1)
        upgrade = plan["upgrades"][0]
        self.assertEqual((upgrade["deployment_id"], upgrade["package"]), ("d1", "libz"))
        self.assertIn(upgrade["version"], ("1.2.0", "1.3.0"))
        # a plan changes nothing a deployment runs
        self.assertEqual(self.ok(self.get("/deployments/d1"))["deployment"]["packages"],
                         [{"package": "libz", "version": "1.0.0"}])

    def test_one_plan_a_day(self):
        self.plan(0, 1)
        self.error(self.post("/plans", OPS, {"day": 0, "slots": 1}), 409, "already_planned")

    def test_windows_respected(self):
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"})          # windows [0, 3]
        self.assertEqual(self.plan(1, 5)["upgrades"], [])
        self.assertEqual(len(self.plan(3, 5)["upgrades"]), 1)
        self.assertEqual(len(self.plan(7, 5)["upgrades"]), 1)

    def test_slots_bound_and_zero(self):
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"})
        self.scan("d2", {"libz": "1.0.0"})
        self.assertEqual(self.plan(0, 0)["upgrades"], [])
        self.assertEqual(len(self.plan(7, 1)["upgrades"]), 1)
        self.assertEqual(len(self.plan(14, 5)["upgrades"]), 2)

    def test_no_fix_released_means_no_upgrade(self):
        self.ok(self.post("/advisories", FEED, {**A1, "ranges": [
            {"introduced": "1.0.0", "fixed": None}]}), 201)
        self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(self.plan(0, 5)["upgrades"], [])

    def test_avoids_a_version_with_a_worse_advisory(self):
        self.ok(self.post("/advisories", FEED, {**A1, "severity": 10}), 201)
        self.ok(self.post("/advisories", FEED, {**A1, "advisory_id": "A2", "severity": 99,
                                                "ranges": [{"introduced": "1.3.0",
                                                            "fixed": None}]}), 201)
        self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(self.plan(0, 5)["upgrades"],
                         [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])

    def test_highest_risk_first(self):
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"})          # criticality 3
        self.scan("d2", {"libz": "1.0.0"})          # criticality 5
        self.assertEqual([u["deployment_id"] for u in self.plan(0, 1)["upgrades"]], ["d2"])

    def test_plan_is_kept_for_retries(self):
        self.ok(self.post("/advisories", FEED, A1), 201)
        self.scan("d1", {"libz": "1.0.0"})
        first = self.post("/plans", OPS, {"day": 0, "slots": 3}, key="p")
        self.assertEqual(self.post("/plans", OPS, {"day": 0, "slots": 3}, key="p"), first)

    def test_invalid(self):
        for body in ({"day": 0}, {"day": 0, "slots": -1}, {"day": 0, "slots": 1001},
                     {"day": 0, "slots": 1, "x": 1}):
            self.error(self.post("/plans", OPS, body), 422, "validation_failed")


class RandomRules(ServiceCase):
    """Rules 3 and 4 hold on random fleets."""

    def test_random_fleets(self):
        for strategy in ("risk", "baseline"):
            planner.STRATEGY = strategy
            try:
                for seed in range(6):
                    self._check(random.Random(seed))
            finally:
                planner.STRATEGY = "risk"

    def _check(self, rng):  # pylint: disable=too-many-locals
        self.tearDown()
        self.setUp()
        packages = [f"p{i}" for i in range(4)]
        versions = {p: [] for p in packages}
        for p in packages:
            for minor in range(6):
                self.release(p, f"1.{minor}.0")
                versions[p].append(f"1.{minor}.0")
        advisories = {}
        for n in range(10):
            p = rng.choice(packages)
            lo = rng.randrange(5)
            hi = rng.choice([None, f"1.{rng.randrange(lo + 1, 6)}.0"])
            ranges = [{"introduced": f"1.{lo}.0", "fixed": hi}]
            body = {**A1, "advisory_id": f"X{n}", "package": p, "ranges": ranges,
                    "severity": rng.randrange(101)}
            self.ok(self.post("/advisories", FEED, body), 201)
            advisories[f"X{n}"] = body
        running = {}
        for d in ("d1", "d2", "d3"):
            running[d] = {p: rng.choice(versions[p]) for p in rng.sample(packages, 3)}
            self.scan(d, running[d])
        windows = {"d1": [0, 3], "d2": [0], "d3": [1]}
        for day in range(7):
            slots = rng.randrange(4)
            plan = self.ok(self.post("/plans", OPS, {"day": day, "slots": slots}), 201)["plan"]
            seen = set()
            for u in plan["upgrades"]:
                d, p, v = u["deployment_id"], u["package"], u["version"]
                self.assertIn(day % 7, windows[d])
                self.assertIn(p, running[d])
                self.assertIn(v, versions[p])
                self.assertGreater(parse_version(v), parse_version(running[d][p]))
                self.assertNotIn((d, p), seen)
                seen.add((d, p))
            self.assertLessEqual(len(plan["upgrades"]), slots)
            if len(plan["upgrades"]) < slots:          # rule 4
                for e in self.exposures()["exposures"]:
                    d, p = e["deployment_id"], e["package"]
                    if day % 7 not in windows[d] or (d, p) in seen:
                        continue
                    ranges = [(parse_version(r["introduced"]) if r["introduced"] else None,
                               parse_version(r["fixed"]) if r["fixed"] else None)
                              for r in advisories[e["advisory_id"]]["ranges"]]
                    closers = [v for v in versions[p]
                               if parse_version(v) > parse_version(e["version"])
                               and not inside(parse_version(v), ranges)]
                    self.assertEqual(closers, [], f"day {day}: {e} could be closed")


class Volume(ServiceCase):
    """The largest load spec §2 allows answers well inside the 1 s limit."""

    def test_worst_case_volume(self):
        import time  # pylint: disable=import-outside-toplevel
        from helpers import RESET as base  # pylint: disable=import-outside-toplevel
        teams = [{"team_id": f"t{i}", "token": f"vt{i}"} for i in range(20)]
        deployments = [{"deployment_id": f"dep{i:03d}", "team_id": f"t{i % 20}",
                        "criticality": 5, "windows": [0, 1]} for i in range(300)]
        self.ok(self.call("POST", "/_test/reset", body={
            **base, "teams": teams, "deployments": deployments}), 204)
        state = self.service.state
        # load through effects directly: the request path is covered elsewhere
        for p in range(100):
            for v in range(30):
                state.apply({"type": "release", "package": f"pkg{p:03d}",
                             "version": f"1.{v}.0", "day": 0})
        for a in range(600):
            state.apply({"type": "advisory", "advisory": {
                "advisory_id": f"ADV{a:04d}", "package": f"pkg{a % 100:03d}",
                "ranges": [{"introduced": f"1.{a // 100}.0",
                            "fixed": f"1.{29 - a // 100 * 2}.0"}],
                "severity": 95, "likelihood": 900, "day": 0}})
        for i in range(300):
            state.apply({"type": "scan", "deployment_id": f"dep{i:03d}", "day": 0,
                         "packages": [{"package": f"pkg{(i + j) % 100:03d}",
                                       "version": "1.6.0"} for j in range(30)]})
        self.assertEqual(state.keys, sorted((d, a) for d, held in state.open.items()
                                            for a in held))
        timings = {}
        for name, call in (("plan", lambda: self.post("/plans", OPS, {"day": 1,
                                                                       "slots": 1000})),
                           ("summary", lambda: self.get("/summary")),
                           ("exposures", lambda: self.get("/exposures?limit=500&after=dep150/x")),
                           ("team", lambda: self.get("/exposures?limit=500", "vt3"))):
            started = time.perf_counter()
            status, answer = call()
            timings[name] = time.perf_counter() - started
            self.assertIn(status, (200, 201), answer)
        self.assertEqual(self.ok(self.get("/summary"))["open_exposures"], 54000)
        for name, seconds in timings.items():
            self.assertLess(seconds, 0.5, f"{name} took {seconds:.2f}s")


if __name__ == "__main__":
    unittest.main()
