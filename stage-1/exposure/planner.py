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
  expected weight of every advisory of that package the target would still be (or newly
  become) exposed to, new exposures getting fresh fix-by days, and prefers the newest version
  among equals.
* A pair's value is the expected weight the upgrade removes over the next `HORIZON_DAYS`
  days. Each day's weight uses that day's overdue factor and an expected exploit factor from
  the advisory's `likelihood` (spec §7), so exposures about to go overdue, or likely to be
  exploited, rank higher than today's weight alone would put them.

The horizon and the tie-break were chosen by playing world_1 quarters (seeds 1 to 5): a
7-day horizon beat 1, 3, 14, 30 and 60 days and "until the next window"; newest-first beat
oldest-first; spending spare slots on upgrades that close nothing did not help.

`PLANNER=baseline` in the environment plays the starting policy of spec §14 instead, for
comparison.
"""
from __future__ import annotations

import math
import os

from .rules import EXPLOITED_FACTOR, OVERDUE_FACTOR, fix_by, weight

STRATEGY = os.environ.get("PLANNER", "risk")
HORIZON_DAYS = 7
EXPLOIT_MEAN_DAYS = 10.0   # assumed mean delay from publication to exploitation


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


def horizon_cost(criticality: int, advisory, due: int, today: int) -> float:
    """The expected weight of an exposure over the horizon starting `today`."""
    total = 0.0
    for at in range(today, today + HORIZON_DAYS):
        total += (criticality * advisory.severity * exploit_factor(advisory, at, today)
                  * (OVERDUE_FACTOR if at > due else 1))
    return total


def risk_plan(state, day: int, slots: int) -> list[dict]:
    """The planner described in the module docstring."""
    candidates = []
    for deployment_id in sorted(state.deployments):
        deployment = state.deployments[deployment_id]
        held = state.open.get(deployment_id)
        if not held or not windowed(deployment, day):
            continue
        packages: dict[str, set] = {}
        for advisory_id, exposure in held.items():
            packages.setdefault(exposure["package"], set()).add(advisory_id)
        for package in sorted(packages):
            best = best_target(state, deployment, held, package, packages[package], day)
            if best is not None:
                candidates.append((-best[0], deployment_id, package, best[1]))
    candidates.sort()
    return [{"deployment_id": d, "package": p, "version": v}
            for _, d, p, v in candidates[:slots]]


def best_target(state, deployment, held, package, open_ids, day):  # pylint: disable=too-many-arguments,too-many-positional-arguments
    """(value, version) of the best upgrade of `package` that closes one of `open_ids`, or
    None when no newer released version closes any."""
    def cost(advisory_ids) -> float:
        total = 0.0
        for advisory_id in advisory_ids:
            advisory = state.advisories[advisory_id]
            due = held[advisory_id]["fix_by"] if advisory_id in held \
                else fix_by(day, advisory.severity)
            total += horizon_cost(deployment.criticality, advisory, due, day)
        return total

    cover = state.cover(package)
    running = deployment.packages[package]
    current = next(parsed for parsed, text, _ in cover if text == running)
    now, best = cost(open_ids), None
    for parsed, text, covering in cover:
        if parsed <= current or open_ids <= covering:
            continue          # not newer, or closes no open exposure
        value = now - cost(covering)
        if best is None or (value, parsed) > (best[0], best[2]):
            best = (value, text, parsed)
    return None if best is None else best[:2]


def baseline_plan(state, day: int, slots: int) -> list[dict]:  # pylint: disable=too-many-locals
    """The starting policy of spec §14."""
    ranked = []
    for deployment_id, held in state.open.items():
        deployment = state.deployments[deployment_id]
        if not windowed(deployment, day):
            continue
        for advisory_id, exposure in held.items():
            advisory = state.advisories[advisory_id]
            cover = state.cover(exposure["package"])
            running = next(parsed for parsed, text, _ in cover if text == exposure["version"])
            target = next((text for parsed, text, covering in cover
                           if parsed > running and advisory_id not in covering), None)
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
