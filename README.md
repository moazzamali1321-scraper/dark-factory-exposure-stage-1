# Express — Starfield Labs × BAND Dark Factory, Exposure track

**Team:** Express (Band Desktop factory of three Claude Code seats)
**Track:** Exposure
**Stage reached in this run:** Stage 1

## How to read this repository

| Path | What it is |
|---|---|
| `stage-1/` | The Stage 1 Exposure service: its `Dockerfile`, `RUN.md`, source and tests. Written by the Express Author seat, independently verified by the Express Reviewer seat. |
| `mandates/` | One generic mandate per seat (`expresslead.md`, `expressauthor.md`, `expressreviewer.md`), each opening with the seat's harness, model and effort. |
| `FACTORY.md` | How the factory is set up and run: seats, handoffs, design choices, costs, time and how bad work is caught. |
| `usage.json` | Tokens used per model, from `python -m harness usage` (model ids, token counts and times only). |
| `room.json` | The full Band room session for this run, added by the owner after completion. |

## Run Stage 1

See `stage-1/RUN.md`. In short:

```sh
docker build -t exposure-stage1 stage-1
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage1
curl http://127.0.0.1:8080/health
```

## Check it

From the kickoff checkout (`starfield-buildathon-2026/`), with the harness venv active:

```sh
python -m harness run --track exposure --repo <path-to-this-repo> --stage 1 --mode isolated --out <new-dir>
python -m harness check <path-to-this-repo> --track exposure
```

Results for this run are recorded in `FACTORY.md` under "Results".
