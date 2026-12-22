# Playwright End-to-End Tests (`tests/e2e/`)

Playwright E2E tests are kept strictly separated from Vitest unit/component tests:

- `vitest.config.ts` explicitly excludes `tests/e2e/**`.
- Run Vitest unit/component tests with `npm test` (or `npm run test:watch`).
- Add standalone Playwright specs (`*.e2e.spec.ts`) inside this directory so unit tests remain fast and independent of running browsers or live backend servers.
