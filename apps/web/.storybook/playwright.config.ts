import path from "node:path";
import { defineConfig } from "@playwright/test";
import workbench from "../playwright.config";

const port = Number(process.env.STORYBOOK_PORT ?? 6171);
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid STORYBOOK_PORT");
const baseURL = `http://127.0.0.1:${port}`;
const outDir = process.env.STORYBOOK_OUT_DIR || "dist/storybook";
const artifactDir = process.env.STUDIO_ARTIFACT_DIR ||
  (port === 6171 ? "test-results/storybook/artifacts" : `test-results/storybook-${port}/artifacts`);

export default defineConfig({
  testDir: "./tests",
  timeout: 60_000,
  workers: process.env.CI ? 3 : 1,
  reporter: "list",
  outputDir: path.resolve(__dirname, "..", artifactDir),
  use: {
    ...workbench.use, browserName: "chromium", baseURL, reducedMotion: "reduce",
    screenshot: "only-on-failure", serviceWorkers: "block",
  },
  webServer: {
    command: `vite preview --host 127.0.0.1 --port ${port} --strictPort --outDir ${outDir}`,
    cwd: path.resolve(__dirname, ".."),
    url: baseURL,
    reuseExistingServer: false,
  },
});
