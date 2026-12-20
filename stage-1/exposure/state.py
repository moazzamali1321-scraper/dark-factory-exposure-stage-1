"""The service's state and the rules that change it.

Every change is an *effect*: a small JSON-able dict that `apply` turns into a state change and
a response body. Requests decide their effect (`decide_*`, which may refuse with an
`ApiError`), then the service applies it and writes it to the journal. Replaying the journal's
effects in order rebuilds the same state, so `apply` must be deterministic and must not fail
on an effect that `decide_*` produced.
"""
from __future__ import annotations

import bisect

from . import planner
from .errors import conflict, not_found
from .rules import fix_by, inside, parse_version, weight

FEED, SCANNER, OPS = "feed", "scanner", "ops"


def team_caller(team_id: str) -> str:
    """The caller name of a team."""
    return f"team:{team_id}"


class Advisory:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    """A published advisory."""

    def __init__(self, body: dict):
        self.advisory_id = body["advisory_id"]
        self.package = body["package"]
        self.ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in body["ranges"]]
        self.parsed = [(parse_version(r["introduced"]) if r["introduced"] is not None else None,
                        parse_version(r["fixed"]) if r["fixed"] is not None else None)
                       for r in body["ranges"]]
        self.severity = body["severity"]
        self.likelihood = body["likelihood"]
        self.published_day = body["day"]
        self.exploited_day = None

    def view(self) -> dict:
        """The advisory as the API shows it (spec §7)."""
        return {"advisory_id": self.advisory_id, "package": self.package,
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day}


class Deployment:  # pylint: disable=too-few-public-methods
    """A deployment: its settings and what its latest scan reported."""

    def __init__(self, row: dict):
        self.deployment_id = row["deployment_id"]
        self.team_id = row["team_id"]
        self.criticality = row["criticality"]
        self.windows = list(row["windows"])
        self.packages: dict[str, str] = {}
        self.last_scan_day = None

    def view(self) -> dict:
        """The deployment as the API shows it (spec §8)."""
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{"package": p, "version": self.packages[p]}
                             for p in sorted(self.packages)],
                "last_scan_day": self.last_scan_day}


class State:  # pylint: disable=too-many-instance-attributes
    """Everything the service knows. Not thread-safe: the service serialises access."""

    def __init__(self):
        self.reset_body: dict | None = None
        self.tokens: dict[str, str] = {}          # token in use -> caller
        self.current: dict[str, str] = {}         # caller -> its token now
        self.used: set[str] = set()               # every token any caller holds or held
        self.teams: dict[str, dict] = {}
        self.deployments: dict[str, Deployment] = {}
        self.releases: dict[str, list] = {}       # package -> sorted [(parsed, text)]
        self.released: set[tuple] = set()         # (package, text)
        self.advisories: dict[str, Advisory] = {}
        self.by_package: dict[str, list] = {}     # package -> [advisory ids]
        self.open: dict[str, dict] = {}           # deployment -> advisory -> exposure
        self.plans: dict[int, dict] = {}
        self.highest = 0
        self.responses: dict[str, dict] = {}      # caller -> key -> stored response
        self.cover_cache: dict[str, list] = {}    # package -> [(parsed, text, {advisory})]
        self.group_cache: dict[str, list] = {}    # package -> cover, newest per set
        self.keys: list[tuple] = []               # (deployment, advisory) open, sorted
        self.parts: dict[str, tuple] = {}         # deployment -> its share of the summary

    # ---- reset ---------------------------------------------------------------------------

    def load_reset(self, body: dict) -> None:
        """Replace everything with a validated reset body (spec §4)."""
        self.__init__()  # pylint: disable=unnecessary-dunder-call
        self.reset_body = body
        for role in (FEED, SCANNER, OPS):
            self._grant(role, body[f"{role}_token"])
        for team in body["teams"]:
            self.teams[team["team_id"]] = {"team_id": team["team_id"]}
            self._grant(team_caller(team["team_id"]), team["token"])
        for row in body["deployments"]:
            self.deployments[row["deployment_id"]] = Deployment(row)
            self.open[row["deployment_id"]] = {}

    def _grant(self, caller: str, token: str) -> None:
        old = self.current.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.current[caller] = token
        self.tokens[token] = caller
        self.used.add(token)

    # ---- callers and idempotency ---------------------------------------------------------

    def caller_of(self, token: str | None) -> str | None:
        """The caller that `token` acts as, or None."""
        return self.tokens.get(token) if token else None

    def stored(self, caller: str, key: str) -> dict | None:
        """The response stored for `caller`'s idempotency key."""
        return self.responses.get(caller, {}).get(key)

    def remember(self, caller: str, key: str, record: dict) -> None:
        """Store a completed response for a key (spec §12)."""
        self.responses.setdefault(caller, {})[key] = record

    def accept_day(self, day: int) -> None:
        """Raise the highest accepted day after a 200 or 201 (spec §3)."""
        if day > self.highest:
            self.highest = day
            self.parts.clear()          # overdue factors depend on the day

    # ---- decisions: check the state a request needs and build its effect -------------------

    def decide_token(self, body: dict) -> dict:
        """POST /tokens (spec §5)."""
        if "team_id" in body:
            if body["team_id"] not in self.teams:
                raise not_found(f"no team {body['team_id']}")
            caller = team_caller(body["team_id"])
        else:
            caller = body["role"]
        if body["token"] in self.used:
            raise conflict("token_taken", "that token is or was held by a caller")
        return {"type": "token", "caller": caller, "token": body["token"], "day": body["day"],
                "who": {"team_id": body["team_id"]} if "team_id" in body
                else {"role": body["role"]}}

    def decide_release(self, body: dict) -> dict:
        """POST /releases (spec §6)."""
        if (body["package"], body["version"]) in self.released:
            raise conflict("already_released", "that version is already released")
        return {"type": "release", "package": body["package"], "version": body["version"],
                "day": body["day"]}

    def decide_advisory(self, body: dict) -> dict:
        """POST /advisories (spec §7)."""
        if body["advisory_id"] in self.advisories:
            raise conflict("already_exists", "that advisory is already published")
        return {"type": "advisory", "advisory": {
            "advisory_id": body["advisory_id"], "package": body["package"],
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in body["ranges"]],
            "severity": body["severity"], "likelihood": body["likelihood"],
            "day": body["day"]}}

    def decide_exploited(self, advisory_id: str, body: dict) -> dict:
        """POST /advisories/{id}/exploited (spec §7)."""
        if self.advisories[advisory_id].exploited_day is not None:
            raise conflict("already_exploited", "that advisory is already flagged")
        return {"type": "exploited", "advisory_id": advisory_id, "day": body["day"]}

    def decide_scan(self, deployment_id: str, body: dict) -> dict:
        """POST /deployments/{id}/scans (spec §8)."""
        for row in body["packages"]:
            if (row["package"], row["version"]) not in self.released:
                raise conflict("unknown_release",
                               f"{row['package']} {row['version']} is not released")
        return {"type": "scan", "deployment_id": deployment_id, "day": body["day"],
                "packages": [{"package": r["package"], "version": r["version"]}
                             for r in body["packages"]]}

    def decide_change(self, deployment_id: str, body: dict) -> dict:
        """POST /deployments/{id}/changes (spec §8)."""
        effect = {"type": "change", "deployment_id": deployment_id, "day": body["day"]}
        for name in ("criticality", "windows"):
            if name in body:
                effect[name] = body[name]
        return effect

    def decide_plan(self, body: dict) -> dict:
        """POST /plans (spec §10)."""
        if body["day"] in self.plans:
            raise conflict("already_planned", "that day already has a plan")
        upgrades = planner.make_plan(self, body["day"], body["slots"])
        return {"type": "plan", "day": body["day"], "slots": body["slots"],
                "upgrades": upgrades}

    # ---- effects ----------------------------------------------------------------------

    def apply(self, effect: dict) -> dict:
        """Carry out an effect; returns the response body it produces."""
        return getattr(self, f"_apply_{effect['type']}")(effect)

    def _apply_token(self, fx: dict) -> dict:
        self._grant(fx["caller"], fx["token"])
        return {"token": {**fx["who"], "day": fx["day"]}}

    def _apply_release(self, fx: dict) -> dict:
        package, text = fx["package"], fx["version"]
        bisect.insort(self.releases.setdefault(package, []), (parse_version(text), text))
        self.released.add((package, text))
        self.cover_cache.pop(package, None)
        self.group_cache.pop(package, None)
        return {"release": {"package": package, "version": text, "day": fx["day"]}}

    def _apply_advisory(self, fx: dict) -> dict:
        advisory = Advisory(fx["advisory"])
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.package, []).append(advisory.advisory_id)
        self.cover_cache.pop(advisory.package, None)
        self.group_cache.pop(advisory.package, None)
        for deployment_id in sorted(self.deployments):
            running = self.deployments[deployment_id].packages.get(advisory.package)
            if running is not None and inside(parse_version(running), advisory.parsed):
                self._open(deployment_id, advisory, running, advisory.published_day)
        return {"advisory": advisory.view()}

    def _apply_exploited(self, fx: dict) -> dict:
        advisory = self.advisories[fx["advisory_id"]]
        advisory.exploited_day = fx["day"]
        self.parts.clear()
        return {"advisory": advisory.view()}

    def _apply_scan(self, fx: dict) -> dict:
        deployment = self.deployments[fx["deployment_id"]]
        deployment.packages = {r["package"]: r["version"] for r in fx["packages"]}
        deployment.last_scan_day = fx["day"]
        held = self.open[deployment.deployment_id]
        holding = {}
        for package, running in deployment.packages.items():
            parsed = parse_version(running)
            for advisory_id in self.by_package.get(package, ()):
                if inside(parsed, self.advisories[advisory_id].parsed):
                    holding[advisory_id] = running
        for advisory_id in [a for a in held if a not in holding]:
            self._close(deployment.deployment_id, advisory_id)
        for advisory_id, running in holding.items():
            if advisory_id in held:
                held[advisory_id]["version"] = running
            else:
                self._open(deployment.deployment_id, self.advisories[advisory_id], running,
                           fx["day"])
        return {"deployment": deployment.view()}

    def _apply_change(self, fx: dict) -> dict:
        deployment = self.deployments[fx["deployment_id"]]
        if "criticality" in fx:
            deployment.criticality = fx["criticality"]
            self.parts.pop(deployment.deployment_id, None)
        if "windows" in fx:
            deployment.windows = list(fx["windows"])
        return {"deployment": deployment.view()}

    def _apply_plan(self, fx: dict) -> dict:
        plan = {"day": fx["day"], "slots": fx["slots"],
                "upgrades": [dict(u) for u in fx["upgrades"]]}
        self.plans[fx["day"]] = plan
        return {"plan": plan}

    def _open(self, deployment_id: str, advisory: Advisory, running: str, day: int) -> None:
        self.open[deployment_id][advisory.advisory_id] = {
            "package": advisory.package, "version": running, "opened_day": day,
            "fix_by": fix_by(day, advisory.severity)}
        bisect.insort(self.keys, (deployment_id, advisory.advisory_id))
        self.parts.pop(deployment_id, None)

    def _close(self, deployment_id: str, advisory_id: str) -> None:
        del self.open[deployment_id][advisory_id]
        del self.keys[bisect.bisect_left(self.keys, (deployment_id, advisory_id))]
        self.parts.pop(deployment_id, None)

    # ---- reads ------------------------------------------------------------------------

    def exposure_view(self, deployment_id: str, advisory_id: str) -> dict:
        """One open exposure as the API shows it (spec §9)."""
        e = self.open[deployment_id][advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "package": e["package"], "version": e["version"],
                "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": self.advisories[advisory_id].exploited_day is not None,
                "overdue": self.highest > e["fix_by"]}

    def summary(self) -> dict:
        """GET /summary (spec §11). Each deployment's share is kept until its exposures or
        criticality change, an advisory is flagged, or the day moves on."""
        totals = [0, 0, 0, 0]
        for deployment_id in self.open:
            part = self.parts.get(deployment_id)
            if part is None:
                part = self._part(deployment_id)
                self.parts[deployment_id] = part
            for index, value in enumerate(part):
                totals[index] += value
        return {"day": self.highest, "open_exposures": totals[0], "overdue": totals[1],
                "exploited_open": totals[2], "risk": totals[3]}

    def _part(self, deployment_id: str) -> tuple:
        """(open, overdue, exploited, risk) of one deployment on the highest day."""
        day, count, overdue, exploited, risk = self.highest, 0, 0, 0, 0
        criticality = self.deployments[deployment_id].criticality
        for advisory_id, e in self.open[deployment_id].items():
            advisory = self.advisories[advisory_id]
            count += 1
            overdue += day > e["fix_by"]
            exploited += advisory.exploited_day is not None
            risk += weight(criticality, advisory.severity, advisory.exploited_day,
                           e["fix_by"], day)
        return count, overdue, exploited, risk

    def cover(self, package: str) -> list:
        """Each released version of `package`, oldest first, with the set of advisories whose
        ranges contain it: [(parsed, text, frozenset(advisory ids))]. Cached until the
        package gets a release or an advisory."""
        cached = self.cover_cache.get(package)
        if cached is None:
            advisories = [self.advisories[a] for a in self.by_package.get(package, ())]
            cached = [(parsed, text, frozenset(a.advisory_id for a in advisories
                                               if inside(parsed, a.parsed)))
                      for parsed, text in self.releases.get(package, ())]
            self.cover_cache[package] = cached
        return cached

    def cover_groups(self, package: str) -> list:
        """`cover`, keeping only the newest version of each distinct set of covering
        advisories: [(parsed, text, frozenset(advisory ids))], oldest first."""
        cached = self.group_cache.get(package)
        if cached is None:
            newest = {}
            for parsed, text, covering in self.cover(package):
                newest[covering] = (parsed, text, covering)
            cached = sorted(newest.values())
            self.group_cache[package] = cached
        return cached
