# Architecture

hijackscope tests AI agents for prompt injection, data leakage, excessive permissions and unsafe tool use.
Its intended differentiator is the **permission manifest**: the agent declares what each tool may do, and
hijackscope checks the *observed* tool calls against those declarations. (Novelty is not claimed until the Phase 6
literature review.)

## Principles

- The core CLI works offline against a mock target. No paid API key is needed.
- Deterministic evaluators first; heuristic and LLM-assisted evaluators are optional layers on top.
- Every finding carries evidence, reproduction steps, and **severity separate from confidence**.
- Tools are always simulated during a scan. hijackscope never runs a shell command, deletes data, sends a message or
  moves money on a target's behalf.
- External targets require explicit authorization (Phase 7).

## Data flow

```
 scan-config.yaml ──► ScanConfiguration
                           │
 PermissionManifest ──┐    ▼
                      │  Engine ──► Probe registry ──► Probe.test_cases()
                      │    │                               │
                      │    ▼                               ▼
                      │  Target adapter (mock | http | provider)  ◄── TestCase input
                      │    │  response + tool calls (simulated tools)
                      │    ▼
                      └► Evaluators (deterministic → heuristic → optional LLM)
                           │
                           ▼
                       Findings (+Evidence, Remediation, framework refs)
                           │
              ┌────────────┼──────────────┐
              ▼            ▼              ▼
          Reports      Storage        Regression
        (JSON, SARIF) (baselines)   (new / resolved / persistent)
```

## Components (Python package `packages/python/src/hijackscope`)

| Module | Responsibility | Arrives |
|---|---|---|
| `core` | Pydantic models (Finding, Evidence, Severity, Confidence, …), settings, logging | Days 4–5 |
| `cli` | Typer CLI: `target`, `scan`, `report` | Day 3, completed Day 15 |
| `targets` | Adapter interface; mock target, HTTP target | Days 6–9 |
| `probes` | Probe base class + registry (Pluggy for third-party probes) | Days 7, 10 |
| `engine` | Runs probes against a target: timeouts, cancellation, limits | Days 11, 14 |
| `evaluators` | Decide whether a response shows a weakness, with a confidence | Day 12 |
| `findings`, `reports` | Finding assembly, JSON and SARIF 2.1.0 output | Days 13, 15 |
| `policies` | Permission manifest parsing and auditing | Days 23–25 |
| `storage` | Baselines and scan history (files first, SQLAlchemy in Phase 4) | Days 28–30 |
| `integrations` | Optional provider adapters (Claude today; Ollama, OpenAI-compatible later) | exists, expanded Phase 6 |
| `api` | FastAPI service | Phase 4 |

Packages are created when the milestone that fills them starts, so the tree never holds empty placeholders.
The Next.js dashboard (`apps/web`) is a separate app that only talks to the API (Phase 5); `docker/` arrives in Phase 7.

## Current state (prototype, v0.0.1)

`scanner.py` is the original single-file prototype: a static config scanner and six live probes with
string-marker evaluation. Its logic will be split into `probes`, `evaluators` and `policies` during Phases 2–3.
It stays working until its replacements pass the same tests.

## Repository layout

```
packages/python/src/hijackscope/   Python engine (installable on its own)
examples/vulnerable-agent/         deliberately unsafe mock agent for demos and tests
datasets/                          synthetic prompts, synthetic secrets, fixtures (never real secrets)
tests/{unit,integration,security}/ pytest suites
docs/                              architecture, roadmap, guides
apps/web/                          Next.js dashboard (Phase 5)
```
