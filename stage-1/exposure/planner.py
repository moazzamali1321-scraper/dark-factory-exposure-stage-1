"""The daily patch plan (spec §10).

Rules 3 and 4 of spec §1 bound every plan: upgrades only for deployments whose windows include
the day, only of packages they run, only to a released version newer than the running one, at
most one per (deployment, package), at most `slots`, and fewer than `slots` only when no other
allowed upgrade would close an open exposure.

Within those rules the planner tries to make the quarter's loss (spec §11) small:

* Candidates are the (deployment, package) pairs in today's windows with an open exposure
  that some newer released version closes. Every such pair is a candidate, so taking the
  `min(slots, candidates)` best ones always satisfies rule 4.
* For each pair it picks the target version that leaves the least risk behind: it sums the
  weight of every advisory of that package the target would still be (or newly become)
  exposed to, including new exposures with fresh fix-by days, and prefers the newest version
  among equals.
* A pair's value is the risk the upgrade removes over the days until the deployment's next
  window, when it could next be upgraded. Each day's weight uses the overdue factor of that
  day and the expected exploit factor from the advisory's `likelihood` (spec §7), so an
  exposure about to go overdue, or likely to be exploited, ranks higher.

`STRATEGY = "baseline"` (environment `PLANNER=baseline`) plays the starting policy of
spec §14 instead, for comparison.
"""
from __future__ import annotations

import math
import os

from .rules import EXPLOITED_FACTOR, OVERDUE_FACTOR, fix_by, weight

STRATEGY = os.environ.get("PLANNER", "risk")
EXPLOIT_MEAN_DAYS = 10.0   # mean delay of exploitation after publication used for estimates


def make_plan(state, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day` with `slots` (spec §10)."""
    if slots <= 0:
        return []
    if STRATEGY == "baseline":
        return baseline_plan(state, day, slots)
    return risk_plan(state, day, slots)


def windowed(deployment, day: int) -> bool:
    """Whether `day` is in the deployment's windows (spec §3)."""
    return day % 7 in deployment.windows


def next_gap(windows, day: int) -> int:
    """Days from `day` to the deployment's next window day after it (1 to 7)."""
    for gap in range(1, 8):
        if (day + gap) % 7 in windows:
            return gap
    return 7


def exploit_factor(advisory, day: int, today: int) -> float:
    """The expected exploit factor of `advisory` on `day`, as known on `today`."""
    if advisory.exploited_day is not None:
        return EXPLOITED_FACTOR if advisory.exploited_day <= day else 1.0
    share = advisory.likelihood / 1000.0
    if share <= 0:
        return 1.0

    def by(at: int) -> float:  # chance it is exploited by `at`
        elapsed = at - advisory.published_day
        return share * (1.0 - math.exp(-elapsed / EXPLOIT_MEAN_DAYS)) if elapsed > 0 else 0.0

    known = by(today)
    if known >= 1.0:
        return 1.0
    chance = max(0.0, (by(day) - known) / (1.0 - known))
    return 1.0 + (EXPLOITED_FACTOR - 1) * chance


def horizon_cost(criticality: int, advisory, due: int, today: int, days: int) -> float:
    """The expected weight of an exposure over `days` days from `today`."""
    total = 0.0
    for at in range(today, today + days):
        total += (criticality * advisory.severity * exploit_factor(advisory, at, today)
                  * (OVERDUE_FACTOR if at > due else 1))
    return total


def risk_plan(state, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals
    """The planner described in the module docstring."""
    candidates = []
    for deployment_id in sorted(state.deployments):
        deployment = state.deployments[deployment_id]
        held = state.open.get(deployment_id)
        if not held or not windowed(deployment, day):
            continue
        gap = next_gap(deployment.windows, day)
        packages: dict[str, list] = {}
        for advisory_id, exposure in held.items():
            packages.setdefault(exposure["package"], []).append(advisory_id)
        for package in sorted(packages):
            open_ids = set(packages[package])
            running = deployment.packages[package]
            cover = state.cover(package)
            current = next(c for c in cover if c[1] == running)

            def cost(advisory_ids, crit=deployment.criticality, held=held, gap=gap):
                total = 0.0
                for advisory_id in advisory_ids:
                    advisory = state.advisories[advisory_id]
                    due = held[advisory_id]["fix_by"] if advisory_id in held \
                        else fix_by(day, advisory.severity)
                    total += horizon_cost(crit, advisory, due, day, gap)
                return total

            now = cost(open_ids)
            best = None
            for parsed, text, covering in cover:
                if parsed <= current[0] or open_ids <= covering:
                    continue      # not newer, or closes no open exposure
                value = now - cost(covering)
                if best is None or (value, parsed) > (best[0], best[1]):
                    best = (value, parsed, text)
            if best is not None:
                candidates.append((-best[0], deployment_id, package, best[2]))
    candidates.sort()
    return [{"deployment_id": d, "package": p, "version": v}
            for _, d, p, v in candidates[:slots]]


def baseline_plan(state, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals
    """The starting policy of spec §14."""
    ranked = []
    for deployment_id, held in state.open.items():
        deployment = state.deployments[deployment_id]
        if not windowed(deployment, day):
            continue
        for advisory_id, exposure in held.items():
            advisory = state.advisories[advisory_id]
            running = next(c for c in state.cover(exposure["package"])
                           if c[1] == exposure["version"])
            target = next((text for parsed, text, covering in state.cover(exposure["package"])
                           if parsed > running[0] and advisory_id not in covering), None)
            if target is None:
                continue
            w = weight(deployment.criticality, advisory.severity, advisory.exploited_day,
                       exposure["fix_by"], day)
            ranked.append((-w, deployment_id, advisory_id, exposure["package"], target))
    ranked.sort()
    upgrades, done = [], set()
    for _, deployment_id, _, package, target in ranked:
        if len(upgrades) >= slots:
            break
        if (deployment_id, package) in done:
            continue
        done.add((deployment_id, package))
        upgrades.append({"deployment_id": deployment_id, "package": package, "version": target})
    return upgrades
