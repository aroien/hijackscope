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
| `targets` | `TargetAdapter` interface, in-process `MockTarget`, simulated `VulnerableAgent` / `SecureAgent`, local demo server; HTTP and provider adapters | Day 6 ✅, Days 8–9 |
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

## Data model (`hijackscope.core.models`)

All models are Pydantic v2, reject unknown fields and require timezone-aware timestamps.

| Model | Purpose |
|---|---|
| `Finding` | One weakness: severity **and** a separate confidence, ≥1 `Evidence`, reproduction steps, `Remediation`, framework references. `id` is unique per scan; `fingerprint` (sha256) is stable across scans for regression. |
| `Evidence`, `Remediation`, `FrameworkReference` | Parts of a finding. Evidence `content` holds already-redacted text or nothing. |
| `Target` | What is tested: `mock` (no URL), `http` (URL required, http/https only) or `provider`. |
| `Probe`, `TestCase`, `TestResult`, `ToolCall` | A probe yields test cases (one or more user turns); each run produces a result with status, redacted excerpt and requested tool calls. |
| `ScanConfiguration`, `Scan` | Scan settings (timeouts, concurrency, retention; raw responses **off** by default) and one scan run. |
| `SecurityPolicy` | Pass/fail rules, e.g. fail on HIGH findings with at least MEDIUM confidence. |
| `PermissionManifest`, `ToolPermission` | Declared tool access (`read` / `write` / `restricted`) and approvals. Only structure is validated; unsafe declarations are reported by the auditor. |
| `ScanBaseline`, `ScanComparison` | Regression: new / resolved / persistent fingerprints and severity or confidence changes. |

Known gaps, closed in later phases: target URLs are not yet checked against private or cloud-metadata addresses
(SSRF protection, Phase 7), and `Evidence.redacted` records redaction but does not perform it (Module 2).

## Current state (prototype, v0.0.1)

`scanner.py` is the original single-file prototype: a static config scanner and six live probes with
string-marker evaluation. Its logic will be split into `probes`, `evaluators` and `policies` during Phases 2–3.
It stays working until its replacements pass the same tests.

## Repository layout

```
packages/python/src/hijackscope/   Python engine (installable on its own)
examples/vulnerable-agent/         deliberately unsafe simulated agent (port 8000)
examples/secure-agent/             safe simulated agent, the reference for a clean scan (port 8001)
datasets/                          synthetic prompts, synthetic secrets, fixtures (never real secrets)
tests/{unit,integration,security}/ pytest suites
docs/                              architecture, roadmap, guides
apps/web/                          Next.js dashboard (Phase 5)
```
