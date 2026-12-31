# Third-Party Licenses & Compatibility Audit

**Project License:** MIT License (see [LICENSE](LICENSE))

All direct backend and frontend dependencies have been reviewed and use permissive licenses compatible with the **MIT License**.

## Backend Dependencies (`backend/requirements.txt`)

| Package | Version Verified | License | MIT Compatible |
| :--- | :--- | :--- | :--- |
| `fastapi` | `0.119.1` | MIT | Yes |
| `uvicorn` | `0.34.3` | BSD-3-Clause | Yes |
| `pydantic` | `2.13.5` | MIT | Yes |
| `pydantic-settings` | `2.11.0` | MIT | Yes |
| `email-validator` | `2.3.0` | Unlicense | Yes |
| `sqlalchemy` | `2.0.59` | MIT | Yes |
| `python-jose` | `3.5.0` | MIT | Yes |
| `passlib` | `1.9.6` | BSD-3-Clause | Yes |
| `bcrypt` | `4.1.3` | Apache-2.0 | Yes |
| `python-multipart` | `0.0.20` | Apache-2.0 | Yes |
| `httpx` | `0.28.1` | BSD-3-Clause | Yes |
| `pytest` | `8.4.2` | MIT | Yes |
| `pytest-asyncio` | `1.2.0` | Apache-2.0 | Yes |

## Frontend CDN Libraries (`frontend/index.html`)

| Library | License | MIT Compatible |
| :--- | :--- | :--- |
| Tailwind CSS | MIT | Yes |
| Lucide Icons | ISC | Yes |
| Chart.js | MIT | Yes |

## Container Base Images

| Image | Notes |
| :--- | :--- |
| `python:3.11-slim` | PSF / Debian base packages |
| `nginx:alpine` | BSD-2-Clause (Nginx) / Alpine packages |
