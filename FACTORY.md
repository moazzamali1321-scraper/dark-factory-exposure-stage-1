# FACTORY — Express

Express is a three-seat software factory run in one Band Desktop room. A human
dispatches one task per stage; from then on the seats plan, build, check and accept the
work among themselves.

## Seats

| Seat | Mandate | Harness | Model | Effort | Owns |
|---|---|---|---|---|---|
| Express Lead | `mandates/expresslead.md` | Claude Code | `claude-opus-5-5` | model default | Reading the dispatched task and spec, splitting work, writing handoffs, keeping one check running at a time, verifying evidence, repository-level docs, final commit and report |
| Express Author | `mandates/expressauthor.md` | Claude Code | `claude-opus-5-5` | model default | The implementation, its tests, its `Dockerfile` and `RUN.md`; fixes for review findings |
| Express Reviewer | `mandates/expressreviewer.md` | Claude Code | `claude-opus-5-5` | model default | Independent black-box tests, code review, the isolated harness run, ACCEPT/REJECT verdict |

All three seats run the same harness and model. The separation comes from ownership and
workspace, not model diversity: each seat has its own workspace folder
(`seats/lead`, `seats/author`, `seats/reviewer`) beside one shared result repository, and
only the Author writes the stage folder.

## Setting it up

1. Create three Claude Code seats in Band Desktop and give each the matching file in
   `mandates/` as its standing instructions. Set each seat's working directory to its own
   folder; give all three the absolute path of the result repository.
2. Put all three in one room (saved team "Express"). Confirm each `@handle` reaches its seat.
3. Prepare the check environment once: Docker, and the kickoff harness in a Python 3.12+
   venv (here WSL `Ubuntu-D`, `~/harness-venv`). Make an empty `checks/` folder.
4. Dispatch one message to the lead with the stage, the spec path and the paths above.

## How a stage runs

1. **Lead** reads the spec and the participant guide, then opens two shared tasks on the
   room board: one for implementation (Author), one for independent verification
   (Reviewer). It pastes the task and the *complete* spec into the room addressed to both,
   because a seat must never have to go looking for requirements.
2. **Author** and **Reviewer** start in parallel. The Author builds; the Reviewer writes its
   own black-box tests from the spec alone, before seeing any code, so its tests are not
   anchored on the implementation.
3. **Author** posts a commit hash with commands run and their real output.
4. **Reviewer** reviews that exact revision, runs its tests and the official harness in
   isolated mode, and sends each reproducible defect straight to the Author
   (input / expected / observed / severity). The Author fixes and posts a new hash. This
   loops until the Reviewer posts an explicit ACCEPT.
5. **Lead** re-checks the evidence (reads the harness report itself, re-runs what it
   needs), writes the repository docs, runs the offline `harness check` and commits.

Only one harness run is allowed at a time across the room, and every run gets a fresh
output folder under `checks/`, so failing runs are preserved as evidence.

## Design choices and what they cost

- **Full spec in every handoff.** Costs a long room message; saves seats from working off
  a summary that dropped a rule.
- **Reviewer writes tests before reading code.** Costs some duplicated effort; catches
  misreadings the Author's own tests would share.
- **One writer per folder.** The Lead and Reviewer never edit the Author's code. Findings
  go back through the room, so every fix traces to a message. Slower than a reviewer
  patching directly, but keeps ownership and history clean.
- **Same model in every seat.** Simplest to stand up and budget; the cost is less diversity
  of mistakes, which the spec-first Reviewer tests partly offset.

## How the factory catches bad work

- The Reviewer's verdict is the acceptance gate; "tests pass" claims without output are
  rejected by mandate.
- The Lead does not relay a pass it has not seen: it reads `report.json` and the harness
  summary lines itself.
- Isolated-mode harness runs (no outbound network, 2 vCPU / 3 GiB) catch services that
  only work with internet access or more resources.

## What went wrong and how it was caught (this run)

- **Plan latency at the spec's maximum volume.** The Author's first revision (`1ac2556`)
  passed the official harness 8/8, its own 65 tests and the stage-1 simulator. The
  Reviewer's own stress script then built a worst case the spec allows (300 deployments,
  54,000 open exposures) and measured 5.6 s per plan and a 1.7 s slowest request under
  50 concurrent requests, which breaks the 1 s limit. The shipped checks never ask this.
  The Author grouped equivalent target versions, cached per-plan costs, and kept the open
  exposure order and summary totals incrementally (`c366b44`): plans 0.10–0.14 s, slowest
  concurrent request 0.44 s on the Reviewer's container.
- **Lenient import.** An export with an extra top-level field was accepted; the spec says
  a document the service did not produce is `422`. Fixed in the same commit.
- **Checking the wrong thing.** The first isolated harness run built the working tree,
  which held an uncommitted Author edit, and some Reviewer measurements reached the
  Author's development server on a shared port instead of the Reviewer's container. Both
  were noticed by the seats, the numbers were discarded, and the rule became: hand off
  only a clean tree that equals the posted hash, do not edit during a review check, and
  the Reviewer tests a container built with `git archive <hash>` on its own port.

## Results

| Item | Result |
|---|---|
| Accepted revision of `stage-1/` | `c366b44ec93f74d16c44e634f40f52b7d31c42d4` (Reviewer ACCEPT) |
| Official harness, isolated, on `c366b44` (`checks/s1-r02`) | stage 1 suite 8/8 pass, `claimed stage: 1` |
| Earlier harness runs | `s1-a01` host on `1ac2556`: 8/8; `s1-r01` isolated on `f01e409` + uncommitted edit: 8/8 (superseded) |
| Author unit tests (`python3 -m unittest discover -s tests`) | 66/66 OK (re-run by the Lead on `c366b44`) |
| Reviewer black-box suite (spec-derived, ~150 validation cases, auth, check order, retries, `docker kill` twice, 50-way concurrency, full volume) | 20/20 on `c366b44` |
| Stage-1 simulator, seed 7 | loss 37,950,378 vs 80,301,721 for the §14 starting policy (the service's `PLANNER=baseline` mode); audit OK |
| Stage-1 simulator, max-size seed 11 | loss 78,473,611; audit OK |

The shipped stage-1 checks are a small share of the graded suite; the Reviewer's suite and
stress runs are the evidence for the parts they do not cover.

**Known limitations.** A malformed `Content-Length` header gets `400` rather than `422`,
and an unknown HTTP method gets `405`; the spec does not name either case. The service
handles requests under one lock, so throughput depends on each request staying short;
measured worst cases are within the limit with margin. All seats ran one model, so the
review has no model diversity.

## Time and spend

- Wall clock, dispatch to Reviewer ACCEPT: about 56 minutes (20:50 → 21:46 UTC,
  2026-12-20), then about 10 minutes of Lead integration.
- Tokens (`usage.json`, three sessions, all `claude-opus-5-5`): 494 input,
  592,182 cache write, 36,761,564 cache read, 191,805 output — about **US$14.15** at the
  harness's listed prices. Counted before the Lead's final commit and report.
- `usage.json` was produced with the kickoff harness's own collector
  (`harness.usage.collect` and its Claude log reader), called once per seat folder,
  because `python -m harness usage <parent folder>` found no sessions on Windows: the
  seats log their backslash working folders, which the parent-folder match misses. The
  script is kept with the run's check outputs (`usage_merge.py`).
