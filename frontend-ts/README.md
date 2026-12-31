# Panthera onca — React + TypeScript + Vite Frontend (`frontend-ts/`)

Modular, strictly-typed React 18 + TypeScript 5 + Vite 5 + Tailwind CSS 3 architecture running **in parallel** with the zero-build `frontend/` SPA. Both share the exact same FastAPI backend (`/api/v1/*`).

## Prerequisites
- **Node.js 20 LTS+** (`node --version`)
- **Backend running** on `http://127.0.0.1:8000`

## Quick Start

```bash
cd frontend-ts
npm install
npm run dev
# Opens http://127.0.0.1:5173 (proxies /api and /health -> http://127.0.0.1:8000)
```

## Typecheck, Build & Test

```bash
npm run typecheck   # tsc --noEmit (strict mode)
npm run build       # tsc + vite build -> dist/
npm run preview     # Preview production bundle on :4173
npm test            # Vitest unit tests
```
