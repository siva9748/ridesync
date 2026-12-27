/**
 * RideSync (SSN / SNUC) — Cloudflare Pages Catch-All Reverse Proxy
 *
 * Proxies all HTTP requests (REST, OAuth redirects, HTML/PWA/Service Worker assets)
 * AND WebSocket upgrades (/ws/rooms/*) from `https://ridesync.pages.dev` to your
 * HTTPS EC2 origin (e.g. `https://13-233-45-67.sslip.io` via Caddy).
 *
 * Required Cloudflare Pages environment variable:
 *   ORIGIN_URL = https://<your-ec2-sslip-domain>   (no trailing slash)
 *
 * Optional environment variable (recommended once tested):
 *   ORIGIN_PROXY_SECRET = <long random string matching Caddy header check>
 */

const HOP_BY_HOP_REQUEST = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "host",
  "content-length",
]);

const HOP_BY_HOP_RESPONSE = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "content-length",
]);

function normalizeOrigin(raw) {
  const trimmed = (raw || "").trim().replace(/\/+$/, "");
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function buildUpstreamHeaders(request, clientUrl, isWebSocket, env) {
  const headers = new Headers();
  for (const [key, value] of request.headers.entries()) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_REQUEST.has(lower)) continue;
    // Preserve Upgrade / Sec-WebSocket-* headers for WebSocket handshakes
    if (!isWebSocket && lower === "upgrade") continue;
    headers.set(key, value);
  }

  headers.set("X-Forwarded-Host", clientUrl.host);
  headers.set("X-Forwarded-Proto", clientUrl.protocol.replace(":", ""));

  const cfIp = request.headers.get("CF-Connecting-IP");
  if (cfIp) {
    headers.set("X-Real-IP", cfIp);
    const existingXff = request.headers.get("X-Forwarded-For");
    headers.set("X-Forwarded-For", existingXff ? `${existingXff}, ${cfIp}` : cfIp);
  }

  if (env.ORIGIN_PROXY_SECRET) {
    headers.set("X-RideSync-Proxy-Secret", env.ORIGIN_PROXY_SECRET);
  }

  return headers;
}

function buildClientResponse(upstreamResp, clientOrigin, upstreamOrigin) {
  const outHeaders = new Headers();

  for (const [key, value] of upstreamResp.headers.entries()) {
    const lower = key.toLowerCase();
    if (lower === "set-cookie" || HOP_BY_HOP_RESPONSE.has(lower)) continue;
    outHeaders.set(key, value);
  }

  // Rewrite Location headers only when pointing back to the EC2 origin
  // (keeps external redirects like login.microsoftonline.com untouched)
  const location = upstreamResp.headers.get("location");
  if (location) {
    try {
      const locUrl = new URL(location, upstreamOrigin);
      if (locUrl.origin === upstreamOrigin) {
        outHeaders.set("Location", `${clientOrigin}${locUrl.pathname}${locUrl.search}${locUrl.hash}`);
      } else {
        outHeaders.set("Location", location);
      }
    } catch {
      outHeaders.set("Location", location);
    }
  }

  // Preserve every Set-Cookie header individually (critical for OAuth callback!)
  const setCookies =
    typeof upstreamResp.headers.getSetCookie === "function"
      ? upstreamResp.headers.getSetCookie()
      : [];
  for (const cookie of setCookies) {
    // Strip any origin-specific Domain attribute so cookies stay host-only on *.pages.dev
    const cleaned = cookie.replace(/;\s*Domain=[^;]*/gi, "");
    outHeaders.append("Set-Cookie", cleaned);
  }

  return new Response(upstreamResp.body, {
    status: upstreamResp.status,
    statusText: upstreamResp.statusText,
    headers: outHeaders,
  });
}

export async function onRequest(context) {
  const { request, env } = context;
  const upstreamOrigin = normalizeOrigin(env.ORIGIN_URL);

  if (!upstreamOrigin) {
    return new Response(
      JSON.stringify({
        error: "Cloudflare Pages ORIGIN_URL is not configured or not https://.",
      }),
      {
        status: 500,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      }
    );
  }

  const clientUrl = new URL(request.url);
  const targetUrl = `${upstreamOrigin}${clientUrl.pathname}${clientUrl.search}`;
  const isWebSocket = (request.headers.get("Upgrade") || "").toLowerCase() === "websocket";
  const upstreamHeaders = buildUpstreamHeaders(request, clientUrl, isWebSocket, env);

  // Pass WebSocket upgrades straight through (101 Switching Protocols)
  if (isWebSocket) {
    try {
      return await fetch(targetUrl, {
        method: request.method,
        headers: upstreamHeaders,
      });
    } catch {
      return new Response("Upstream WebSocket origin unreachable.", { status: 502 });
    }
  }

  const method = request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD";

  try {
    const upstreamResp = await fetch(targetUrl, {
      method,
      headers: upstreamHeaders,
      body: hasBody ? request.body : undefined,
      redirect: "manual",
    });
    return buildClientResponse(upstreamResp, clientUrl.origin, upstreamOrigin);
  } catch {
    return new Response(
      JSON.stringify({ error: "RideSync origin server is temporarily unreachable." }),
      {
        status: 502,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      }
    );
  }
}
