import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium, defineConfig } from "@playwright/test";

function resolveChromiumExecutable(): string | undefined {
  const fromEnv = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (fromEnv && fs.existsSync(fromEnv)) {
    return fromEnv;
  }

  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && fs.existsSync(defaultPath)) {
      return defaultPath;
    }
  } catch {
    // Fall through to cached ms-playwright lookup
  }

  const cacheRoot = path.join(os.homedir(), ".cache", "ms-playwright");
  if (fs.existsSync(cacheRoot)) {
    const entries = fs
      .readdirSync(cacheRoot)
      .filter((name) => name.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const entry of entries) {
      const candidates = [
        path.join(cacheRoot, entry, "chrome-linux64", "chrome"),
        path.join(cacheRoot, entry, "chrome-linux", "chrome"),
      ];
      for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    }
  }

  return undefined;
}

function buildLaunchEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (typeof value === "string") {
      env[key] = value;
    }
  }
  // Chromium's POSIX SingletonSocket path fails if TMPDIR exceeds Linux's 107-byte sun_path limit.
  const currentTmp = env.TMPDIR ?? "";
  if (currentTmp.length === 0 || currentTmp.length > 40) {
    env.TMPDIR = "/tmp";
  }
  return env;
}

const executablePath = resolveChromiumExecutable();
const baseURL = process.env.E2E_BASE_URL ?? "http://127.0.0.1:3000";

export default defineConfig({
  testDir: "./e2e",
  testMatch: "**/*.spec.ts",
  fullyParallel: true,
  workers: process.env.CI ? 2 : undefined,
  retries: 0,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: [
    ["list"],
    ["json", { outputFile: "test-results/ux-gates/playwright-report.json" }],
  ],
  outputDir: "test-results/ux-gates/artifacts",
  webServer: process.env.E2E_START_SERVER === "1"
    ? {
        command: "npm run start",
        url: baseURL,
        reuseExistingServer: false,
        env: { HPM_API_INTERNAL_URL: "http://127.0.0.1:1" },
      }
    : undefined,
  use: {
    baseURL,
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
    locale: "en-US",
    timezoneId: "UTC",
    reducedMotion: "no-preference",
    trace: "retain-on-failure",
    launchOptions: {
      headless: true,
      ...(executablePath ? { executablePath } : {}),
      env: buildLaunchEnv(),
    },
  },
  projects: [
    {
      name: "glacier-chromium",
      testIgnore: /gate[45]-.*\.spec\.ts/,
      use: {
        browserName: "chromium",
      },
    },
    {
      // Gate 4/5 accumulate suite metrics in module scope and write a single
      // report JSON in afterAll (Gate 5 also exercises a live stateful hpm serve).
      name: "glacier-chromium-gates",
      testMatch: /gate[45]-.*\.spec\.ts/,
      fullyParallel: false,
      use: {
        browserName: "chromium",
      },
    },
  ],
});
