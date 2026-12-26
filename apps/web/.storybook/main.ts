import { fileURLToPath } from "node:url";
import type { StorybookConfig } from "@storybook/nextjs-vite";
import { mergeConfig } from "vite";

const config: StorybookConfig = {
  framework: "@storybook/nextjs-vite",
  typescript: { reactDocgen: false },
  stories: ["../stories/*.stories.tsx", "../stories/studio/**/*.stories.@(ts|tsx)"],
  addons: ["@storybook/addon-a11y"],
  staticDirs: ["../public"],
  core: { disableTelemetry: true },
  viteFinal: (viteConfig) => mergeConfig(viteConfig, {
    resolve: {
      alias: [
        { find: "@/lib/api/client", replacement: fileURLToPath(new URL("../stories/api.fixture.ts", import.meta.url)) },
        { find: "@/lib/api/sse-store", replacement: fileURLToPath(new URL("../stories/studio/shared/sse.fixture.ts", import.meta.url)) },
        { find: "@", replacement: fileURLToPath(new URL("../src", import.meta.url)) },
      ],
    },
  }),
};

export default config;
