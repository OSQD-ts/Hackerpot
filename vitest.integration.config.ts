import { defineConfig } from "vitest/config";

// The integration suite: the stores and sinks against real servers, kept apart from `npm test`.
//
// Each suite needs a backend named by an `HP_IT_*` variable and skips itself, saying which,
// when it is unset, so `npm run test:integration` on a bare checkout reports skips rather than
// failures. `scripts/integration-up.sh` starts every backend in Docker and prints the
// variables; CI runs the same script (.github/workflows/integration.yml).
//
// One file at a time: the suites share a handful of containers on one machine, and a cold
// Kafka consumer group or a Keycloak login is slower than vitest's default patience.
export default defineConfig({
  test: {
    environment: "node",
    include: ["tests/integration/**/*.test.ts"],
    testTimeout: 60_000,
    hookTimeout: 120_000,
    pool: "forks",
    fileParallelism: false,
  },
});
