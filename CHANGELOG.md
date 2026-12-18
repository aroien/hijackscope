# Changelog

All notable changes are listed here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Changed
- Demo server and page moved into the package (`hijackscope.targets.demo_server`); example `server.py` files are
  thin launchers. Malformed requests (non-object JSON, bad `Content-Length`) now get 400 instead of crashing.
- CLI rebuilt on Typer with Rich tables: `hijackscope version`, `scan`, `probe`; exit code `2` for usage or
  input errors (bad URL scheme, unreadable or invalid config). Typer is the first runtime dependency.
- CI runs on pushes to `main` and on pull requests (no duplicate runs for PR branches).
- Restructured into a monorepo: the engine is the installable package `packages/python/src/hijackscope`.
- License changed from MIT to Apache-2.0.
- Requires Python 3.12+; packaging with uv; CLI is now the `hijackscope` command.

### Added
- `hijackscope.targets`: `TargetAdapter` interface, in-process `MockTarget`, simulated `VulnerableAgent` and
  `SecureAgent`; new `examples/secure-agent/` (port 8001) that passes every check.
- YAML scan config files (`hijackscope config validate`) with strict safe parsing (no object tags, aliases,
  duplicate keys; 1 MiB cap); `HIJACKSCOPE_LOG_LEVEL` / `HIJACKSCOPE_LOG_FORMAT` settings; structured JSON logs on
  stderr with redaction of credential-like keys and URL credentials; `examples/scan-config.yaml`, `.env.example`.
- Typed Pydantic v2 data models in `hijackscope.core.models` (Finding, Evidence, Target, Scan, PermissionManifest,
  baselines, ...) with severity separate from confidence, mandatory evidence and stable fingerprints.
- CONTRIBUTING guide (branches, conventional commits, PR checklist, probe safety rules), Contributor Covenant 2.1
  Code of Conduct, SECURITY policy with private vulnerability reporting, issue forms and PR template.
- Local demo page for the vulnerable agent (try attacks, run all probes) at http://127.0.0.1:8000/.
- Architecture document and phased roadmap.
- Ruff (with bandit security rules) and mypy checks in CI.

## [0.0.1] - 2026-12-17

### Added
- Prototype static config scanner, six live probes, deliberately vulnerable demo agent, optional Claude adapter.
