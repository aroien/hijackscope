## What and why

<!-- What does this change, and why? Link the issue: "Closes #123". -->

## How it was tested

<!-- Commands run and results. New behavior needs tests, including failure and edge cases. -->

## Checklist

- [ ] Conventional commit title (`feat: ...`, `fix: ...`, `docs: ...`)
- [ ] `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy` and `uv run pytest` pass
- [ ] Docs updated; `CHANGELOG.md` updated under **Unreleased** for user-facing changes
- [ ] No real secrets, credentials or personal data (tests and fixtures use synthetic values)
- [ ] Probes and tests cause no real side effects (no shell, file deletion, messages, payments, external calls)
