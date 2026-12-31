# Contributing to Panthera onca

Thank you for considering contributing to **Panthera onca**! By participating, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## How to Contribute

### Reporting Bugs or Requesting Features
1. Check existing issues to avoid duplicates.
2. Open a new issue using the appropriate template in `.github/ISSUE_TEMPLATE/`.
3. **Never post security vulnerabilities publicly** — follow [SECURITY.md](SECURITY.md).

### Submitting Pull Requests
1. Fork the repository and create a branch from `main`:
   - `feat/<short-description>` for new features
   - `fix/<short-description>` for bug fixes
   - `docs/<short-description>` for documentation updates
   - `security/<short-description>` for hardening fixes
2. Make focused, well-structured commits (Conventional Commits recommended: `feat:`, `fix:`, `docs:`, `test:`, `chore:`).
3. Ensure **no secrets, tokens, `.env` files, or `.db` files** are included.
4. Add or update automated tests in `backend/tests/`.
5. Run checks locally before opening the PR:

```bash
cd backend
.venv/bin/python -m pytest -v

# Optional linter/formatter (see pyproject.toml)
ruff check app tests
ruff format --check app tests
```

## Coding & Security Standards

- **Backend (Python 3.11+ / FastAPI):**
  - Follow PEP 8 and `pyproject.toml` Ruff rules.
  - Use `app.core.time_utils` (`utc_now_naive` / `utc_iso`) instead of `datetime.utcnow()`.
  - Protect mutating endpoints with `require_permission(...)` respecting Segregation of Duties (SoD).
  - Validate external URLs with `validate_http_url()` and neutralize CSV exports with `sanitize_csv_cell()`.
  - Always use SQLAlchemy ORM parameterized queries (never interpolate raw SQL).
- **Frontend (Vanilla JS / Tailwind / Chart.js):**
  - Always escape user-supplied data via `escapeHtml()` / `escapeJsAttr()` before rendering into HTML.
  - Use `safeHttpUrl()` for dynamic links and add `data-i18n` attributes for new UI strings (`pt-BR`, `en-US`, `es-ES`).

## Licensing

By submitting a pull request, you agree that your contributions will be licensed under the project's [MIT License](LICENSE).
