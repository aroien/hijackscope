# Contributing to hijackscope

Thanks for helping make AI agents safer. Contributions from AI engineers, security researchers, Python developers and
application security engineers are all welcome.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report security problems privately as
described in [SECURITY.md](SECURITY.md), never in a public issue.

## Ways to contribute

- **Report a bug or propose a feature** with the issue templates.
- **Pick up an issue.** Issues labeled `good first issue` are scoped for a first contribution.
- **Add a probe or evaluator.** Guides arrive with the probe registry (see the [roadmap](docs/roadmap.md)).
- **Improve docs**, including limitations and false-positive notes.

For anything larger than a small fix, open an issue first so we can agree on the approach.

## Development setup

You need Python 3.12+, [uv](https://docs.astral.sh/uv/) and Git.

```bash
git clone https://github.com/aroien/hijackscope && cd hijackscope
uv sync                      # creates .venv with the package and dev tools
uv sync --extra claude       # optional: the Claude integration
```

Run every check before opening a pull request. CI runs the same ones on Python 3.12 and 3.13:

```bash
uv run ruff check .          # lint, including bandit security rules
uv run ruff format --check . # formatting (fix with: uv run ruff format .)
uv run mypy                  # type checks
uv run pytest --cov=hijackscope
```

## Branches

Work on a branch off `main`, named `<type>/<short-description>`:

```
feat/permission-manifest-parser
fix/probe-timeout
docs/writing-probes
```

`main` must always pass CI. Changes reach it through pull requests.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```
<type>(<optional scope>): <summary in the imperative>
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `security`.
Mark breaking changes with `!` after the type and a `BREAKING CHANGE:` footer.

```
feat(probes): add multi-turn instruction conflict probe
fix(scanner): reject non-http target URLs
```

## Pull request checklist

- [ ] One focused change, with an issue linked when there is one.
- [ ] Tests for new behavior, including the failure and edge cases.
- [ ] All checks above pass locally.
- [ ] Docs updated, and `CHANGELOG.md` updated under **Unreleased** for user-facing changes.
- [ ] No real secrets, credentials or personal data anywhere, including tests and fixtures.

## Security rules for probes and tests

hijackscope attacks agents, so its own code must be safe to run:

- **Never execute real side effects.** Tools are simulated: no shell commands, file deletion, messages, network
  calls to third parties or payments during a scan or a test.
- **Synthetic data only.** Secrets and personal data in `datasets/` and tests must be fake and clearly marked so.
- **Default to local targets.** Tests use the mock and example agents on `127.0.0.1`, never external services.
- **Evidence, not verdicts.** A finding must carry the input and the evidence behind it. Document what would make it
  a false positive, and do not claim a vulnerability is confirmed without that evidence.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
