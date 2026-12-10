# Contributing

## Setup

```bash
uv sync
uv run pytest tests/ -q
```

Python 3.13 is required (`uv` manages the interpreter). Docker is required
for image builds and the end-to-end script.

Deployment scripts:

```bash
bash -n deploy/install.sh deploy/update.sh deploy/uninstall.sh deploy/e2e.sh
docker compose config --quiet
bash deploy/e2e.sh
```

## Rules

- Run the full test suite before opening a pull request. Add tests with
  every bug fix and behaviour change.
- Keep commits focused and use Conventional Commits
  (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- No secrets, real tokens, or real callback captures in the repository.
  Hosted Canarytokens fixtures must stay synthetic and sanitized.
- Dependency changes go through `uv.lock`. After changing dependencies,
  regenerate `requirements.txt`:

  ```bash
  uv lock
  uv export --frozen --no-dev --format requirements-txt --no-emit-package honeypot > requirements.txt
  ```

- Base images are pinned by digest. Update the digest in the same commit
  that bumps the tag.
- Documentation stays short and plain: steps and commands over prose.

## Security reports

Follow `SECURITY.md`. Do not attach exploit details to public issues.
