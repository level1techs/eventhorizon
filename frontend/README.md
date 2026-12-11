# Event Horizon web UI

The single-page web interface of the collector: Vue 3 with TypeScript, built
with Vite. The collector serves the built files from `backend/static/`; there
is no Node.js in the container image.

## Develop

Requires Node.js 22.22+, 24.15+ or 26+ (the locked Vitest and jsdom versions
need one of these).

```bash
cd frontend
npm ci
npm run dev
```

The development server listens on <http://localhost:5173> and forwards
`/api` to a collector at `http://localhost:8000`. Sign in with the collector's
admin token as usual.

## Test

```bash
npm test
```

Vitest runs `tests/**/*.test.ts` in Node; a test that mounts components opts
into jsdom with a `// @vitest-environment jsdom` comment.

## Build and ship

```bash
npm run build
```

This type-checks with `vue-tsc` and writes the production build to
`frontend/dist/` (not tracked). To ship it, replace the contents of
`backend/static/` with `frontend/dist/`, removing the old hashed files under
`assets/`, and commit the result with the source change: the image copies
`backend/static/` as it is in the tree.

Fonts are self-hosted under `public/fonts/` (with their licences) and declared
in `src/fonts.generated.css`; colours, type and logo rules are in
`docs/BRANDING.md`.
