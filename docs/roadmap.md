# Roadmap

Milestones run in order. A phase is done only when its acceptance criteria pass in CI.
Status: ✅ done · 🔄 in progress · ⬜ not started.

## Phase 1: Foundation 🔄

| Day | Task | Acceptance criteria | Status |
|---|---|---|---|
| 1 | Inspect environment, architecture doc, structure, package init, roadmap | Package installs with `uv sync`; pytest, ruff, mypy run clean | ✅ |
| 2 | Repo conventions | Apache-2.0, README, CONTRIBUTING (branches, conventional commits), CODE_OF_CONDUCT, SECURITY.md | ✅ |
| 3 | CLI entry point | `hijackscope --help` and `hijackscope version` via Typer; existing `scan`/`probe` still work | ✅ |
| 4 | Data models | Pydantic v2 models for all §6 entities; Severity/Confidence/Status enums; serialization + validation tests | ✅ |
| 5 | Config, settings, logging | YAML scan config loads into `ScanConfiguration`; env settings; structlog JSON logs; tests | ✅ |
| 6 | Mock targets | Mock target adapter; vulnerable and secure example agents | ✅ |
| 7 | Probe registry, CI | Registry discovers probes; CI runs lint, types and tests on 3.12 and 3.13 | ⬜ |

**Phase complete when:** installable package, CLI, validated models, mock target, automated tests all green.

**Extra (outside the plan):** temporary demo page for the vulnerable agent, for hands-on testing and demos until the Phase 5 dashboard replaces it. ✅

## Phase 2: Security engine ⬜ (Days 8–15)

Target adapter interface → mock behaviors and fixtures → probe base classes → scan engine → evaluators → findings
with evidence/severity/confidence/remediation → timeouts and limits → end-to-end CLI:

```bash
hijackscope target add --name demo-agent --type mock
hijackscope scan --target demo-agent --profile basic
hijackscope report --format json
```

**Complete when:** a CLI scan produces reproducible findings from real mock-target behavior.

## Phase 3: Security modules ⬜ (Days 16–30) → v0.1.0

Prompt injection · sensitive data leakage · permission auditor · tool execution security · regression
(`--compare latest`). **Minimum:** all five modules, ≥5 probes, deterministic evaluation, JSON reports,
reproducible findings, unit + integration tests, install docs.

## Later phases ⬜

4. FastAPI + SQLAlchemy/Alembic + auth (Days 31–40)
5. Next.js dashboard (Days 41–52)
6. Provider adapters, adaptive tests, RAG security, benchmark, permission-boundary research (Days 53–65)
7. Hardening: SSRF protection, rate limits, redaction, audit logs, Docker (Days 66–77)
8. Full test pass, docs, release v0.1.0, article (Days 78–90)

Details for each phase are tracked here and will become GitHub issues with acceptance criteria.
