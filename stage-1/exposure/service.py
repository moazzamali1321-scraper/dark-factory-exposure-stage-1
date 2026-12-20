"""The API: routes each request, checks it in the order of spec §4, and makes every state
change durable before answering.

One lock serialises all requests, so each one sees and leaves a consistent state; a change
is applied, written to the journal and synced before its response leaves (spec §2).
"""
from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import sys
import threading
from urllib.parse import parse_qs, unquote

from . import validation
from .errors import ApiError, conflict, invalid, not_found
from .journal import Journal
from .rules import is_id
from .state import FEED, OPS, SCANNER, State

EXPORT_FORMAT = "exposure-stage-1/journal-v1"
LIMIT_RE = re.compile(r"[0-9]{1,6}")


def canonical(value) -> str:
    """A body in a form where equal JSON values are equal strings."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def checksum(records: list) -> str:
    """The checksum an export carries over its records."""
    return hashlib.sha256(canonical(records).encode()).hexdigest()


def _reject_constant(name):
    raise ValueError(f"not JSON: {name}")


def parse_body(raw: bytes):
    """A request body as JSON, or 422."""
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError):
        raise invalid("the body is not JSON") from None


def replay(records: list) -> State:
    """A state rebuilt from journal records. Raises on records the service did not write."""
    state = State()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("a record is not an object")
        if record.get("kind") == "reset":
            state.load_reset(validation.reset(record["body"]))
        elif record.get("kind") == "request" and state.reset_body is not None:
            if record["effect"] is not None:
                state.apply(record["effect"])
            if record["day"] is not None:
                state.accept_day(record["day"])
            state.remember(record["caller"], record["key"], {
                "path": record["path"], "body": record["body"],
                "status": record["status"], "response": record["response"]})
        else:
            raise ValueError("unknown record")
    return state


class Service:
    """The Exposure service over a data directory."""

    def __init__(self, data_dir: str):
        self.lock = threading.Lock()
        self.journal = Journal(data_dir)
        self.records = self.journal.load()
        self.state = replay(self.records)

    # ---- plumbing --------------------------------------------------------------------

    def _commit(self, record: dict) -> None:
        try:
            self.journal.append(record)
        except OSError as error:      # state and disk disagree: restart from the journal
            print(f"journal write failed: {error}", file=sys.stderr, flush=True)
            os._exit(1)
        self.records.append(record)

    def _caller(self, headers) -> str:
        value = headers.get("Authorization") or ""
        scheme, _, token = value.partition(" ")
        caller = self.state.caller_of(token.strip()) if scheme.lower() == "bearer" else None
        if caller is None:
            raise ApiError(401, "unauthenticated", "a valid bearer token is required")
        return caller

    @staticmethod
    def _allow(caller: str, *roles: str) -> None:
        kind = "team" if caller.startswith("team:") else caller
        if kind not in roles:
            raise ApiError(403, "forbidden", "this caller may not make this call")

    def _deployment(self, deployment_id: str, caller: str | None = None):
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None or (caller and caller.startswith("team:")
                                  and caller != f"team:{deployment.team_id}"):
            raise not_found(f"no deployment {deployment_id}")
        return deployment

    def _advisory(self, advisory_id: str):
        advisory = self.state.advisories.get(advisory_id)
        if advisory is None:
            raise not_found(f"no advisory {advisory_id}")
        return advisory

    # ---- entry point -----------------------------------------------------------------

    def handle(self, method: str, target: str, headers, raw: bytes):
        """Answer one request: (status, JSON body or None)."""
        path, _, query = target.partition("?")
        parts = [unquote(p) for p in path.split("/")[1:]]
        try:
            with self.lock:
                return self._route(method, path, parts, query, headers, raw)
        except ApiError as error:
            return error.status, error.body()

    def _route(self, method, path, parts, query, headers, raw):  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-return-statements,too-many-branches
        routes = {
            ("GET", ("health",)): lambda: (200, {"status": "ok"}),
            ("POST", ("_test", "reset")): lambda: self.reset(raw),
            ("GET", ("_test", "export")): self.export,
            ("POST", ("_test", "import")): lambda: self.import_(raw),
            ("POST", ("tokens",)): lambda: self.mutate(
                headers, raw, path, (OPS,), None, validation.token,
                lambda _, body: self.state.decide_token(body), 200),
            ("POST", ("releases",)): lambda: self.mutate(
                headers, raw, path, (FEED,), None, validation.release,
                lambda _, body: self.state.decide_release(body), 201),
            ("POST", ("advisories",)): lambda: self.mutate(
                headers, raw, path, (FEED,), None, validation.advisory,
                lambda _, body: self.state.decide_advisory(body), 201),
            ("POST", ("plans",)): lambda: self.mutate(
                headers, raw, path, (OPS,), None, validation.plan,
                lambda _, body: self.state.decide_plan(body), 201),
            ("GET", ("exposures",)): lambda: self.exposures(headers, query),
            ("GET", ("summary",)): lambda: self.summary(headers),
        }
        key = (method, tuple(parts))
        if key in routes:
            return routes[key]()
        if len(parts) == 2 and parts[0] == "advisories" and method == "GET":
            return self.get_advisory(headers, parts[1])
        if len(parts) == 3 and parts[0] == "advisories" and parts[2] == "exploited" \
                and method == "POST":
            return self.mutate(headers, raw, path, (FEED,), lambda: self._advisory(parts[1]),
                               validation.exploited,
                               lambda a, body: self.state.decide_exploited(a.advisory_id, body),
                               200)
        if len(parts) == 2 and parts[0] == "deployments" and method == "GET":
            return self.get_deployment(headers, parts[1])
        if len(parts) == 3 and parts[0] == "deployments" and method == "POST":
            if parts[2] == "scans":
                return self.mutate(headers, raw, path, (SCANNER,),
                                   lambda: self._deployment(parts[1]), validation.scan,
                                   lambda d, body: self.state.decide_scan(d.deployment_id, body),
                                   200)
            if parts[2] == "changes":
                return self.mutate(headers, raw, path, (OPS,),
                                   lambda: self._deployment(parts[1]), validation.change,
                                   lambda d, body: self.state.decide_change(d.deployment_id,
                                                                            body), 200)
        if any(k[1] == tuple(parts) for k in routes):
            raise ApiError(405, "method_not_allowed", f"{method} is not allowed here")
        raise not_found(f"no route {method} {path}")

    # ---- changes ----------------------------------------------------------------------

    def mutate(self, headers, raw, path, roles, find, validate, decide, success):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """A state-changing request, checked in the order of spec §4 and kept for retries
        (spec §12)."""
        caller = self._caller(headers)
        self._allow(caller, *roles)
        target = find() if find else None
        body = validate(parse_body(raw))
        key = validation.idempotency_key(headers.get("Idempotency-Key"))
        body_text = canonical(body)
        stored = self.state.stored(caller, key)
        if stored is not None:
            if stored["path"] != path or stored["body"] != body_text:
                raise conflict("idempotency_key_reuse",
                               "this key was used for a different request")
            return stored["status"], stored["response"]
        effect, accepted = None, None
        try:
            if body["day"] < self.state.highest:
                raise conflict("stale_time", f"day {body['day']} is before day "
                                             f"{self.state.highest}")
            effect = decide(target, body)
            status, response = success, self.state.apply(effect)
            accepted = body["day"]
        except ApiError as error:
            effect, status, response = None, error.status, error.body()
        record = {"kind": "request", "caller": caller, "key": key, "path": path,
                  "body": body_text, "status": status, "response": response,
                  "effect": effect, "day": accepted}
        self._commit(record)
        if accepted is not None:
            self.state.accept_day(accepted)
        self.state.remember(caller, key, {"path": path, "body": body_text, "status": status,
                                          "response": response})
        return status, response

    def reset(self, raw):
        """POST /_test/reset (spec §4)."""
        body = validation.reset(parse_body(raw))
        record = {"kind": "reset", "body": body}
        state = State()
        state.load_reset(body)
        self.journal.replace([record])
        self.records, self.state = [record], state
        return 204, None

    def export(self):
        """GET /_test/export (spec §13)."""
        return 200, {"format": EXPORT_FORMAT, "records": self.records,
                     "checksum": checksum(self.records)}

    def import_(self, raw):
        """POST /_test/import (spec §13)."""
        document = parse_body(raw)
        if not isinstance(document, dict) \
                or set(document) != {"format", "records", "checksum"} \
                or document.get("format") != EXPORT_FORMAT \
                or not isinstance(document.get("records"), list) \
                or document.get("checksum") != checksum(document["records"]):
            raise invalid("not an export of this service")
        records = document["records"]
        try:
            state = replay(records)
        except Exception:  # pylint: disable=broad-except
            raise invalid("not an export of this service") from None
        self.journal.replace(records)
        self.records, self.state = list(records), state
        return 204, None

    # ---- reads ------------------------------------------------------------------------

    def get_deployment(self, headers, deployment_id):
        """GET /deployments/{id} (spec §8)."""
        caller = self._caller(headers)
        self._allow(caller, "team", OPS)
        return 200, {"deployment": self._deployment(deployment_id, caller).view()}

    def get_advisory(self, headers, advisory_id):
        """GET /advisories/{id} (spec §7)."""
        caller = self._caller(headers)
        self._allow(caller, OPS)
        return 200, {"advisory": self._advisory(advisory_id).view()}

    def summary(self, headers):
        """GET /summary (spec §11)."""
        caller = self._caller(headers)
        self._allow(caller, OPS)
        return 200, self.state.summary()

    def exposures(self, headers, query):
        """GET /exposures (spec §9)."""
        caller = self._caller(headers)
        self._allow(caller, "team", OPS)
        params = parse_qs(query, keep_blank_values=True)
        one = {name: values[-1] for name, values in params.items()}
        if "deployment_id" in one:
            only = self._deployment(one["deployment_id"], caller).deployment_id
            scope = lambda d: d == only  # noqa: E731
        elif caller.startswith("team:"):
            team_id = caller[len("team:"):]
            scope = lambda d: self.state.deployments[d].team_id == team_id  # noqa: E731
        else:
            scope = None
        limit = 100
        if "limit" in one:
            if not LIMIT_RE.fullmatch(one["limit"]) or not 1 <= int(one["limit"]) <= 500:
                raise invalid("limit must be 1 to 500")
            limit = int(one["limit"])
        after = None
        if "after" in one:
            pieces = one["after"].split("/")
            if len(pieces) != 2 or not all(is_id(p) for p in pieces):
                raise invalid("after must be <deployment_id>/<advisory_id>")
            after = tuple(pieces)
        keys = self.state.keys
        start = bisect.bisect_right(keys, after) if after is not None else 0
        page = []
        for index in range(start, len(keys)):
            if scope is None or scope(keys[index][0]):
                if len(page) == limit:
                    return 200, {"exposures": [self.state.exposure_view(d, a) for d, a in page],
                                 "has_more": True}
                page.append(keys[index])
        return 200, {"exposures": [self.state.exposure_view(d, a) for d, a in page],
                     "has_more": False}
