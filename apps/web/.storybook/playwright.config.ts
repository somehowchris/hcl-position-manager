import path from "node:path";
import { defineConfig } from "@playwright/test";
import workbench from "../playwright.config";

const baseURL = "http://127.0.0.1:6171";

export default defineConfig({
  testDir: "./tests",
  timeout: 30_000,
  workers: 1,
  reporter: "list",
  outputDir: "../test-results/storybook/artifacts",
  use: { ...workbench.use, browserName: "chromium", baseURL, reducedMotion: "reduce" },
  webServer: {
    command: "vite preview --host 127.0.0.1 --port 6171 --strictPort --outDir dist/storybook",
    cwd: path.resolve(__dirname, ".."),
    url: baseURL,
    reuseExistingServer: false,
  },
});
