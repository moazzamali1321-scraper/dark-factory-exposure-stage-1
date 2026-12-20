"""Shape checks for request bodies (spec §4: a malformed body, a missing field, a wrong type,
a value out of range or a field not named for it is 422 validation_failed).

Every function takes the parsed JSON and returns it in normal form or raises `invalid`.
"""
from __future__ import annotations

from .errors import invalid
from .rules import is_id, is_package, parse_version


def is_int(value) -> bool:
    """A JSON integer (booleans are not integers here)."""
    return type(value) is int  # pylint: disable=unidiomatic-typecheck


def fields(body, required: tuple, optional: tuple = (), what: str = "body") -> dict:
    """`body` must be an object holding every `required` field and nothing beyond
    `required` and `optional`."""
    if not isinstance(body, dict):
        raise invalid(f"{what} must be an object")
    unknown = sorted(set(body) - set(required) - set(optional))
    if unknown:
        raise invalid(f"{what} has unknown field {unknown[0]!r}")
    missing = [name for name in required if name not in body]
    if missing:
        raise invalid(f"{what} is missing {missing[0]!r}")
    return body


def integer(value, name: str, low: int | None = None, high: int | None = None) -> int:
    """An integer within [low, high]."""
    if not is_int(value):
        raise invalid(f"{name} must be an integer")
    if (low is not None and value < low) or (high is not None and value > high):
        raise invalid(f"{name} is out of range")
    return value


def day(value) -> int:
    """A day: an integer 0 or more (spec §3)."""
    return integer(value, "day", 0)


def identifier(value, name: str) -> str:
    """An id (spec §3)."""
    if not is_id(value):
        raise invalid(f"{name} must be an id")
    return value


def package(value, name: str = "package") -> str:
    """A package name (spec §3)."""
    if not is_package(value):
        raise invalid(f"{name} must be a package name")
    return value


def version(value, name: str = "version") -> str:
    """A version (spec §3)."""
    if parse_version(value) is None:
        raise invalid(f"{name} must be a version")
    return value


def nonempty_string(value, name: str) -> str:
    """A non-empty string."""
    if not isinstance(value, str) or not value:
        raise invalid(f"{name} must be a non-empty string")
    return value


def criticality(value) -> int:
    """An integer from 1 to 5 (spec §4)."""
    return integer(value, "criticality", 1, 5)


def windows(value) -> list:
    """A non-empty list of distinct integers from 0 to 6 (spec §4)."""
    if not isinstance(value, list) or not value:
        raise invalid("windows must be a non-empty list")
    for item in value:
        integer(item, "windows", 0, 6)
    if len(set(value)) != len(value):
        raise invalid("windows must be distinct")
    return list(value)


def reset(body) -> dict:
    """The body of POST /_test/reset (spec §4)."""
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise invalid("teams and deployments must be lists")
    tokens = [nonempty_string(body[name], name)
              for name in ("feed_token", "scanner_token", "ops_token")]
    teams = []
    for row in body["teams"]:
        fields(row, ("team_id", "token"), what="team")
        teams.append({"team_id": identifier(row["team_id"], "team_id"),
                      "token": nonempty_string(row["token"], "token")})
        tokens.append(row["token"])
    team_ids = [t["team_id"] for t in teams]
    if len(set(team_ids)) != len(team_ids):
        raise invalid("team ids must be unique")
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens must be unique")
    deployments = []
    for row in body["deployments"]:
        fields(row, ("deployment_id", "team_id", "criticality", "windows"), what="deployment")
        if row["team_id"] not in team_ids:
            raise invalid("a deployment's team_id must be a listed team")
        deployments.append({"deployment_id": identifier(row["deployment_id"], "deployment_id"),
                            "team_id": row["team_id"],
                            "criticality": criticality(row["criticality"]),
                            "windows": windows(row["windows"])})
    deployment_ids = [d["deployment_id"] for d in deployments]
    if len(set(deployment_ids)) != len(deployment_ids):
        raise invalid("deployment ids must be unique")
    return {"teams": teams, "deployments": deployments, "feed_token": body["feed_token"],
            "scanner_token": body["scanner_token"], "ops_token": body["ops_token"]}


def token(body) -> dict:
    """The body of POST /tokens (spec §5): exactly one of `role` and `team_id`."""
    fields(body, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise invalid("name exactly one of role and team_id")
    nonempty_string(body["token"], "token")
    day(body["day"])
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            raise invalid("role must be feed or scanner")
    else:
        identifier(body["team_id"], "team_id")
    return body


def release(body) -> dict:
    """The body of POST /releases (spec §6)."""
    fields(body, ("package", "version", "day"))
    package(body["package"])
    version(body["version"])
    day(body["day"])
    return body


def advisory(body) -> dict:
    """The body of POST /advisories (spec §7)."""
    fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    identifier(body["advisory_id"], "advisory_id")
    package(body["package"])
    ranges = body["ranges"]
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
        raise invalid("ranges must hold 1 to 10 ranges")
    for row in ranges:
        fields(row, ("introduced", "fixed"), what="range")
        bounds = []
        for name in ("introduced", "fixed"):
            if row[name] is not None:
                version(row[name], name)
                bounds.append(parse_version(row[name]))
        if len(bounds) == 2 and not bounds[0] < bounds[1]:
            raise invalid("introduced must be older than fixed")
    integer(body["severity"], "severity", 0, 100)
    integer(body["likelihood"], "likelihood", 0, 1000)
    day(body["day"])
    return body


def exploited(body) -> dict:
    """The body of POST /advisories/{id}/exploited (spec §7)."""
    fields(body, ("day",))
    day(body["day"])
    return body


def scan(body) -> dict:
    """The body of POST /deployments/{id}/scans (spec §8)."""
    fields(body, ("day", "packages"))
    day(body["day"])
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    seen = set()
    for row in body["packages"]:
        fields(row, ("package", "version"), what="package")
        package(row["package"])
        version(row["version"])
        if row["package"] in seen:
            raise invalid(f"package {row['package']!r} is listed twice")
        seen.add(row["package"])
    return body


def change(body) -> dict:
    """The body of POST /deployments/{id}/changes (spec §8)."""
    fields(body, ("day",), ("criticality", "windows"))
    day(body["day"])
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change carries criticality or windows")
    if "criticality" in body:
        criticality(body["criticality"])
    if "windows" in body:
        windows(body["windows"])
    return body


def plan(body) -> dict:
    """The body of POST /plans (spec §10)."""
    fields(body, ("day", "slots"))
    day(body["day"])
    integer(body["slots"], "slots", 0, 1000)
    return body


def idempotency_key(value) -> str:
    """An Idempotency-Key header: 1 to 200 characters (spec §12)."""
    if value is None or not 1 <= len(value) <= 200:
        raise invalid("Idempotency-Key must be 1 to 200 characters")
    return value
