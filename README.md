# Exposure — Starfield Labs × BAND Dark Factory

**Track:** Exposure  
**Team:** Express  
**Implementation:** Stage 1  
**Architecture:** Three-seat autonomous AI software factory

A Stage 1 implementation of the Exposure challenge from the Starfield Labs × BAND Dark Factory Hackathon. The project was developed through a coordinated workflow involving implementation, independent review, testing, and final verification.

## Project Overview

This repository contains the Stage 1 Exposure service, its tests, execution instructions, factory documentation, and supporting run artifacts.

A key aspect of this project is its autonomous AI-agent workflow. After the initial setup and task assignment, the agents coordinated implementation, review, testing, and verification without ongoing human intervention.

## Autonomous AI-Agent Workflow

The project used three dedicated AI-agent seats in a BAND Desktop room:

| Agent | Responsibility |
|---|---|
| Express Lead | Coordinates tasks, manages handoffs, verifies results, and maintains project documentation |
| Express Author | Designs and implements the service and its tests |
| Express Reviewer | Independently reviews the implementation, runs black-box tests, and verifies the official harness |

Each agent had a separate workspace and a dedicated mandate.

**Human involvement:** Human intervention was not required during the agents' implementation and review workflow after initial configuration and task assignment.

## Repository Structure

| Path | Description |
|---|---|
| `stage-1/` | Stage 1 service, Dockerfile, source code, tests, and run instructions |
| `mandates/` | Role-specific instructions for the three agents |
| `FACTORY.md` | Factory architecture, workflow, design decisions, testing evidence, and results |
| `room.json` | Downloaded BAND room session transcript |
| `usage.json` | Agent usage information |
| `README.md` | Project overview and instructions |

## Technology

- Python
- Docker
- SQLite
- Python Standard Library
- Automated and black-box testing
- BAND Desktop
- Claude Code

## Run the Service

Build the Docker image:

```bash
docker build -t exposure-stage1 stage-1
```

Start the service:

```bash
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage1
```

Check the health endpoint:

```bash
curl http://127.0.0.1:8080/health
```

For additional configuration and execution details, see [`stage-1/RUN.md`](stage-1/RUN.md).

## Verification Results

The Stage 1 implementation was independently reviewed and tested.

| Verification | Result |
|---|---:|
| Official isolated Stage 1 harness | 8/8 passed |
| Author unit tests | 66/66 passed |
| Independent reviewer black-box suite | 20/20 passed |
| Maximum-volume planning stress test | Within measured performance limits |

The official harness reported Stage 1 as the highest contiguous and claimed stage.

Detailed evidence and known limitations are documented in [`FACTORY.md`](FACTORY.md).

## Other Project: Complete Four-Stage Implementation

This Stage 1 repository is separate from the original complete four-stage implementation.

Explore the full project here:

**[Dark Factory — Exposure: Four-Stage Implementation](https://github.com/moazzamali1321-scraper/dark-factory-exposure-four-stages)**

## Additional Documentation

- [Factory Workflow and Results](FACTORY.md)
- [Stage 1 Run Instructions](stage-1/RUN.md)

---

**Project:** Starfield Labs × BAND Dark Factory — Exposure Track  
**Repository:** [dark-factory-exposure-stage-1](https://github.com/moazzamali1321-scraper/dark-factory-exposure-stage-1)