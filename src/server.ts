import handler from "@tanstack/react-start/server-entry";
import { withSecurityHeaders } from "@/lib/security-headers";

/**
 * Cloudflare Worker entry.
 *
 * In production the app page is a prerendered static asset, served by
 * Cloudflare before this Worker is ever invoked. Server rendering is only
 * needed at build time, to prerender "/". So the Worker renders "/" (for the
 * prerender step, or if the asset were ever missing) and answers every other
 * path with a plain 404. Either way the response carries the security headers.
 */
export default {
  async fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === "/" || pathname === "/index.html") {
      return withSecurityHeaders(await handler.fetch(request));
    }
    return withSecurityHeaders(
      new Response("Not found\n", {
        status: 404,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      }),
    );
  },
};
