import { defineConfig, mergeConfig } from "vitest/config";
import base from "./vitest.config.ts";

// For `npm run bench`: runs the benchmarks in `bench` in place of the tests,
// with the simnet tracking the costs of each call.
export default mergeConfig(
  base,
  defineConfig({
    test: {
      include: ["bench/**/*.bench.ts"],
      environmentOptions: {
        clarinet: { costs: true },
      },
    },
  }),
);
