import { defineConfig } from "vite";
import { cloudflare } from "@cloudflare/vite-plugin";
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import viteReact from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Cloudflare Workers deploy, per Cloudflare's TanStack Start guide:
// https://developers.cloudflare.com/workers/framework-guides/web-apps/tanstack-start/
//
// The app is client-only (scripts run in a browser Web Worker, nothing on the
// server), so the page is prerendered to static HTML at build time. That lets
// public/_headers (security headers, CSP) apply to it: Cloudflare only applies
// _headers to static assets, never to responses rendered by the Worker.
export default defineConfig({
  server: {
    port: 8080,
    strictPort: true,
  },
  resolve: { tsconfigPaths: true },
  plugins: [
    cloudflare({ viteEnvironment: { name: "ssr" } }),
    tailwindcss(),
    tanstackStart({
      prerender: { enabled: true, crawlLinks: false },
      pages: [{ path: "/" }],
    }),
    viteReact(),
  ],
});
