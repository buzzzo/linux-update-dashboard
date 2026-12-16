import { BlockList, isIP } from "net";
import type { Context } from "hono";
import { createMiddleware } from "hono/factory";
import { getConnInfo } from "@hono/node-server/conninfo";
import { and, eq } from "drizzle-orm";
import { getDb } from "../db";
import { users } from "../db/schema";
import { logger } from "../logger";
import {
  createSession,
  clearSession,
  setSessionTokenOverride,
  verifySessionToken,
  getSessionToken,
} from "./session";

/**
 * Header-based sign-in for deployments behind an authenticating reverse proxy
 * (for example a LemonLDAP::NG handler). The proxy authenticates the user and
 * forwards the username in a header; Ludash accepts that header only from the
 * proxy addresses listed in LUDASH_HEADER_AUTH_TRUSTED_PROXIES, and only for
 * accounts that already exist.
 */
export const HEADER_AUTH_USER_HEADER_ENV = "LUDASH_HEADER_AUTH_USER_HEADER";
export const HEADER_AUTH_EMAIL_HEADER_ENV = "LUDASH_HEADER_AUTH_EMAIL_HEADER";
export const HEADER_AUTH_TRUSTED_PROXIES_ENV = "LUDASH_HEADER_AUTH_TRUSTED_PROXIES";
export const HEADER_AUTH_LOGOUT_URL_ENV = "LUDASH_HEADER_AUTH_LOGOUT_URL";

const MAX_USERNAME_LENGTH = 256;
// Token characters of RFC 9110 header names.
const HEADER_NAME_PATTERN = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;

export interface HeaderAuthConfig {
  /** Lower-case name of the header that carries the username. */
  userHeader: string;
  /** Lower-case name of the header that carries the email, which is the local username. */
  emailHeader: string;
  trustedProxies: BlockList;
  trustedProxyList: string[];
  logoutUrl: string | null;
}

let _config: HeaderAuthConfig | null | undefined;

function configError(name: string, message: string): Error {
  return new Error(`Configuration error: ${name} ${message}`);
}

function readEnv(name: string): string | undefined {
  const value = process.env[name]?.trim();
  return value ? value : undefined;
}

/** Strips the IPv4-mapped IPv6 prefix so `::ffff:10.0.0.5` matches `10.0.0.0/8`. */
function normalizeIp(address: string): string {
  const trimmed = address.trim();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(trimmed);
  return mapped ? mapped[1] : trimmed;
}

export function parseTrustedProxies(value: string): { list: BlockList; entries: string[] } {
  const list = new BlockList();
  const entries = value
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  if (entries.length === 0) {
    throw configError(HEADER_AUTH_TRUSTED_PROXIES_ENV, "must list at least one proxy address.");
  }
  for (const entry of entries) {
    const [address, prefixText, ...rest] = entry.split("/");
    const family = isIP(address);
    if (!family || rest.length > 0) {
      throw configError(
        HEADER_AUTH_TRUSTED_PROXIES_ENV,
        `contains an invalid IP address or CIDR range ("${entry}").`,
      );
    }
    const type = family === 6 ? "ipv6" : "ipv4";
    if (prefixText === undefined) {
      list.addAddress(address, type);
      continue;
    }
    const maxPrefix = family === 6 ? 128 : 32;
    const prefix = /^\d+$/.test(prefixText) ? Number(prefixText) : NaN;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) {
      throw configError(
        HEADER_AUTH_TRUSTED_PROXIES_ENV,
        `contains an invalid prefix length ("${entry}").`,
      );
    }
    // A range covering every address would let any client send the header.
    if (prefix === 0) {
      throw configError(
        HEADER_AUTH_TRUSTED_PROXIES_ENV,
        `must not trust every address ("${entry}"); list the proxy addresses.`,
      );
    }
    list.addSubnet(address, prefix, type);
  }
  return { list, entries };
}

/** Reads and validates the header authentication environment. Throws on invalid values. */
export function loadHeaderAuthConfig(): HeaderAuthConfig | null {
  const userHeader = readEnv(HEADER_AUTH_USER_HEADER_ENV);
  const emailHeader = readEnv(HEADER_AUTH_EMAIL_HEADER_ENV);
  const proxies = readEnv(HEADER_AUTH_TRUSTED_PROXIES_ENV);
  const logoutUrl = readEnv(HEADER_AUTH_LOGOUT_URL_ENV);

  if (!userHeader) {
    if (proxies || logoutUrl || emailHeader) {
      throw new Error(
        `Configuration error: ${HEADER_AUTH_USER_HEADER_ENV} must be set to use header authentication.`,
      );
    }
    return null;
  }
  if (!HEADER_NAME_PATTERN.test(userHeader)) {
    throw configError(HEADER_AUTH_USER_HEADER_ENV, `must be a valid HTTP header name (got "${userHeader}").`);
  }
  if (!emailHeader) {
    throw new Error(
      `Configuration error: ${HEADER_AUTH_EMAIL_HEADER_ENV} is required when ${HEADER_AUTH_USER_HEADER_ENV} is set.`,
    );
  }
  if (!HEADER_NAME_PATTERN.test(emailHeader)) {
    throw configError(HEADER_AUTH_EMAIL_HEADER_ENV, `must be a valid HTTP header name (got "${emailHeader}").`);
  }
  if (!proxies) {
    throw new Error(
      `Configuration error: ${HEADER_AUTH_TRUSTED_PROXIES_ENV} is required when ${HEADER_AUTH_USER_HEADER_ENV} is set.`,
    );
  }
  const { list, entries } = parseTrustedProxies(proxies);

  if (logoutUrl) {
    let url: URL;
    try {
      url = new URL(logoutUrl);
    } catch {
      throw configError(HEADER_AUTH_LOGOUT_URL_ENV, `must be a valid URL (got "${logoutUrl}").`);
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      throw configError(HEADER_AUTH_LOGOUT_URL_ENV, "must be an http:// or https:// URL.");
    }
  }

  return {
    userHeader: userHeader.toLowerCase(),
    emailHeader: emailHeader.toLowerCase(),
    trustedProxies: list,
    trustedProxyList: entries,
    logoutUrl: logoutUrl ?? null,
  };
}

export function initHeaderAuth(): HeaderAuthConfig | null {
  _config = loadHeaderAuthConfig();
  return _config;
}

export function resetHeaderAuth(): void {
  _config = undefined;
}

export function getHeaderAuthConfig(): HeaderAuthConfig | null {
  if (_config === undefined) _config = loadHeaderAuthConfig();
  return _config;
}

export function isHeaderAuthEnabled(): boolean {
  return getHeaderAuthConfig() !== null;
}

/**
 * Whether the TCP peer is one of the configured proxies. Uses the socket
 * address on purpose: X-Forwarded-For is client-controlled and must never
 * decide whether the identity header is trusted.
 */
export function isTrustedHeaderAuthPeer(c: Context): boolean {
  const config = getHeaderAuthConfig();
  if (!config) return false;
  let address: string | undefined;
  try {
    address = getConnInfo(c).remote.address;
  } catch {
    return false;
  }
  if (!address) return false;
  const ip = normalizeIp(address);
  const family = isIP(ip);
  if (!family) return false;
  return config.trustedProxies.check(ip, family === 6 ? "ipv6" : "ipv4");
}

/** A header value without surrounding blanks, or null when absent or malformed. */
function readHeaderValue(c: Context, header: string): string | null {
  const raw = c.req.header(header)?.trim();
  if (!raw || raw.length > MAX_USERNAME_LENGTH) return null;
  // Control characters never belong to a username.
  if (/[\u0000-\u001f\u007f]/.test(raw)) return null;
  return raw;
}

/**
 * The local username the proxy vouches for: the email (local usernames carry
 * the domain, such as buzzz@gci.it). The username header must be present and
 * match the part before the @, so a proxy mapping error cannot pick an account.
 */
function readHeaderIdentity(c: Context, config: HeaderAuthConfig): string | null {
  const email = readHeaderValue(c, config.emailHeader);
  const name = readHeaderValue(c, config.userHeader);
  if (!email || !name) return null;
  const at = email.indexOf("@");
  if (at < 1 || at !== email.lastIndexOf("@") || at === email.length - 1) return null;
  if (email.slice(0, at).toLowerCase() !== name.toLowerCase()) {
    logger.warn("Header authentication refused: username and email headers disagree", {
      username: name.slice(0, 64),
    });
    return null;
  }
  return email;
}

/**
 * Signs the user named by the proxy header in with an ordinary session cookie,
 * so everything downstream keeps working unchanged. The header stays
 * authoritative: a header session ends as soon as the proxy stops vouching for
 * the same user.
 */
export const headerAuthMiddleware = createMiddleware(async (c, next) => {
  const config = getHeaderAuthConfig();
  if (!config) return next();

  // API tokens are validated by the auth middleware.
  if (c.req.header("authorization")?.startsWith("Bearer ")) return next();

  const trusted = isTrustedHeaderAuthPeer(c);
  const headerUsername = trusted ? readHeaderIdentity(c, config) : null;
  const token = getSessionToken(c);
  const existing = token ? await verifySessionToken(token) : null;
  const isWebSocketUpgrade = c.req.header("upgrade")?.toLowerCase() === "websocket";

  if (existing?.authMethod === "header") {
    if (headerUsername && headerUsername === existing.username) return next();
    // The proxy no longer vouches for this user: the header session is over.
    setSessionTokenOverride(c, null);
    if (!isWebSocketUpgrade) clearSession(c);
  } else if (existing && (!headerUsername || headerUsername === existing.username)) {
    return next();
  }

  if (!headerUsername) return next();

  const user = getDb()
    .select({ id: users.id, username: users.username, disabled: users.disabled })
    .from(users)
    .where(and(eq(users.username, headerUsername), eq(users.authProvider, "password")))
    .get();
  if (!user || user.disabled === 1) {
    logger.warn("Header authentication refused: no enabled local account with this username", {
      username: headerUsername.slice(0, 64),
    });
    setSessionTokenOverride(c, null);
    return next();
  }

  // The browser's cookie cannot be set during a WebSocket handshake; the SPA
  // has already received it through an earlier request.
  if (isWebSocketUpgrade) {
    setSessionTokenOverride(c, null);
    return next();
  }

  const newToken = await createSession(c, user.id, user.username, "header");
  setSessionTokenOverride(c, newToken);
  return next();
});
