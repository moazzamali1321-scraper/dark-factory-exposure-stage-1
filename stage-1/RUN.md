# Exposure — stage 1

An HTTP service, Python 3.12 standard library only (no third-party packages).

## Build and run

```sh
docker build -t exposure-stage-1 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
curl http://localhost:8080/health          # 200 once ready
```

The service listens on `$PORT` (default 8080). State lives in `$DATA_DIR`
(default `/app/data` in the image), so it survives a restart of the same container.

Without Docker (Python 3.12+): `PORT=8080 DATA_DIR=./data python -m exposure`.

## Tests

```sh
python3 -m unittest discover -s tests      # from this folder; Python 3.12+, no packages
```

The suite covers validation and check order, callers and tokens, records, exposures and
paging, the summary, retries, plans (rules 3 and 4 on random fleets), restarts with a torn
journal, export/import, and a real server process answering 50 concurrent requests and then
killed with SIGKILL.

## Design

- **Layout.** `exposure/rules.py` (versions, ranges, fix-by, weight), `validation.py`
  (request shapes), `state.py` (the model and its effects), `planner.py` (plans),
  `journal.py` (durability), `service.py` (routing, check order, retries), `server.py`
  (HTTP/1.1, one thread per connection).
- **Check order (spec §4).** Token → caller's permission → ids in the path → body and
  `Idempotency-Key` → a repeated key → `stale_time` → the state the request needs.
- **Durability (spec §2).** Every keyed request that reaches the repeated-key check produces
  a journal record — its effect (or none, for a refusal), its response and the accepted day.
  The record is appended to `journal.jsonl` and `fsync`ed before the response is sent. On
  start the journal is replayed; a torn last line (never answered) is dropped. Reset and
  import rewrite the journal atomically (temp file, fsync, rename).
- **Concurrency.** One lock serialises request handling, so every request sees and leaves a
  consistent state and two retries of one key cannot both act.
- **Retries (spec §12).** Responses are stored per caller (`feed`, `scanner`, `ops`, or a
  team) and key, with the path and the body in canonical JSON. They survive restarts and
  token changes, and are recognised before `stale_time`.
- **State transfer (spec §13).** `GET /_test/export` returns the journal records with a
  format tag and a SHA-256 checksum; import checks both, replays the records into a fresh
  state, and only then replaces the current one.
- **Planner (spec §10, §14).** For each deployment in today's windows and each package with
  an open exposure that a newer released version closes, it picks the target version that
  leaves the least weight (including exposures the target would newly open), and values the
  upgrade by the weight it removes until the deployment's next window, using each day's
  overdue factor and an expected exploit factor from `likelihood`. The best `slots` pairs are
  taken; since every such pair is a candidate, rule 4 holds. `PLANNER=baseline` runs the
  starting policy of §14 for comparison.
