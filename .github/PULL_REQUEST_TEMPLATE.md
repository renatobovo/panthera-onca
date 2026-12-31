## Summary
<!-- Briefly describe what this PR changes and why. -->

## Related Issue
Closes #

## Type of Change
- [ ] `feat`: New feature
- [ ] `fix`: Bug fix
- [ ] `security`: Security hardening / fix
- [ ] `docs`: Documentation update
- [ ] `refactor`: Code refactoring without behavior change
- [ ] `test`: Tests added or updated

## Security & Quality Checklist
- [ ] No secrets, tokens, `.env`, certificates, or `.db` files included
- [ ] Mutating endpoints enforce `require_permission(...)` respecting Segregation of Duties (SoD)
- [ ] User-supplied values are escaped (`escapeHtml` / `escapeJsAttr` / `sanitize_csv_cell` / `validate_http_url`)
- [ ] New UI strings include `data-i18n` entries (`pt-BR`, `en-US`, `es-ES`)
- [ ] Automated tests pass (`cd backend && .venv/bin/python -m pytest -v`)
- [ ] Changes documented in `CHANGELOG.md` (if user-facing)
