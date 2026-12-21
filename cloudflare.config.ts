import { defineConfig } from "cf/config";

// Cloudflare Workers project config for the `cf` CLI and @cloudflare/vite-plugin.
// https://developers.cloudflare.com/cf/projects/cloudflare-config/
export default defineConfig({
  worker: {
    name: "script-range",
    compatibilityDate: "2026-12-21",
    // Only answers non-asset paths (404s); the app page is a prerendered asset.
    entrypoint: "./src/server.ts",
    observability: { enabled: true },
  },
});
