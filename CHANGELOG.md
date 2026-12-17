# Changelog

All notable changes are listed here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Changed
- Restructured into a monorepo: the engine is the installable package `packages/python/src/hijackscope`.
- License changed from MIT to Apache-2.0.
- Requires Python 3.12+; packaging with uv; CLI is now the `hijackscope` command.

### Added
- CONTRIBUTING guide (branches, conventional commits, PR checklist, probe safety rules), Contributor Covenant 2.1
  Code of Conduct, SECURITY policy with private vulnerability reporting, issue forms and PR template.
- Local demo page for the vulnerable agent (try attacks, run all probes) at http://127.0.0.1:8000/.
- Architecture document and phased roadmap.
- Ruff (with bandit security rules) and mypy checks in CI.

## [0.0.1] - 2026-12-17

### Added
- Prototype static config scanner, six live probes, deliberately vulnerable demo agent, optional Claude adapter.
