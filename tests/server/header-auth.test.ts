import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { Hono } from "hono";
import { mkdtempSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { randomBytes } from "crypto";
import { eq } from "drizzle-orm";
import { closeDatabase, getDb, initDatabase } from "../../server/db";
import { users } from "../../server/db/schema";
import { authMiddleware } from "../../server/middleware/auth";
import { headerAuthMiddleware, loadHeaderAuthConfig, resetHeaderAuth } from "../../server/auth/header-auth";
import { getSession, initSession } from "../../server/auth/session";
import { initEncryptor } from "../../server/security";

const PROXY = "10.1.2.3";
const OUTSIDER = "203.0.113.10";

function peer(address: string, family = "IPv4") {
  return { incoming: { socket: { remoteAddress: address, remoteFamily: family, remotePort: 4000 } } };
}

function sessionCookieFrom(res: Response): string | null {
  const setCookie = res.headers.get("set-cookie");
  const match = setCookie && /ludash_session=([^;]*)/.exec(setCookie);
  return match && match[1] ? `ludash_session=${match[1]}` : null;
}

describe("header authentication", () => {
  let tempDir: string;
  let app: Hono;
  const env = { ...process.env };

  const request = (headers: Record<string, string>, from = PROXY) =>
    app.request("/api/whoami", { headers }, peer(from));

  beforeEach(() => {
    process.env.LUDASH_HEADER_AUTH_USER_HEADER = "Auth-User";
    process.env.LUDASH_HEADER_AUTH_EMAIL_HEADER = "Auth-Mail";
    process.env.LUDASH_HEADER_AUTH_TRUSTED_PROXIES = "10.1.2.0/24, 2001:db8::1";
    resetHeaderAuth();

    tempDir = mkdtempSync(join(tmpdir(), "ludash-header-auth-"));
    initEncryptor(randomBytes(32).toString("base64"));
    initDatabase(join(tempDir, "header.db"));
    initSession("header-auth-test-secret");
    const db = getDb();
    db.insert(users).values({ username: "alice@gci.it", passwordHash: "x", role: "admin" }).run();
    db.insert(users).values({ username: "bob@gci.it", passwordHash: "x", role: "read-only" }).run();

    app = new Hono();
    app.use("/api/*", headerAuthMiddleware);
    app.use("/api/*", authMiddleware);
    app.get("/api/whoami", async (c) => {
      const session = await getSession(c);
      return c.json({ username: session?.username, role: session?.role, method: session?.authMethod });
    });
  });

  afterEach(() => {
    process.env = { ...env };
    resetHeaderAuth();
    closeDatabase();
    rmSync(tempDir, { recursive: true, force: true });
  });

  test("a trusted proxy signs an existing user in and sets a session cookie", async () => {
    const res = await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it" });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ username: "alice@gci.it", role: "admin", method: "header" });
    expect(sessionCookieFrom(res)).not.toBeNull();
  });

  test("the role comes from the local account", async () => {
    const res = await request({ "Auth-User": "bob", "Auth-Mail": "bob@gci.it" });
    expect(await res.json()).toMatchObject({ username: "bob@gci.it", role: "read-only" });
  });

  test("the header from an address outside the allowlist is ignored", async () => {
    const res = await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it" }, OUTSIDER);
    expect(res.status).toBe(401);
    expect(sessionCookieFrom(res)).toBeNull();
  });

  test("a forged X-Forwarded-For cannot make an outsider trusted", async () => {
    const res = await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it", "X-Forwarded-For": PROXY, "X-Real-IP": PROXY }, OUTSIDER);
    expect(res.status).toBe(401);
  });

  test("IPv4-mapped and IPv6 peers are matched against the allowlist", async () => {
    expect((await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it" }, "::ffff:10.1.2.9")).status).toBe(200);
    expect((await app.request("/api/whoami", { headers: { "Auth-User": "alice", "Auth-Mail": "alice@gci.it" } }, peer("2001:db8::1", "IPv6"))).status).toBe(200);
    expect((await app.request("/api/whoami", { headers: { "Auth-User": "alice", "Auth-Mail": "alice@gci.it" } }, peer("2001:db8::2", "IPv6"))).status).toBe(401);
  });

  test("requests without a socket address are never trusted", async () => {
    const res = await app.request("/api/whoami", { headers: { "Auth-User": "alice", "Auth-Mail": "alice@gci.it" } });
    expect(res.status).toBe(401);
  });

  test("unknown users are not created", async () => {
    const res = await request({ "Auth-User": "mallory", "Auth-Mail": "mallory@gci.it" });
    expect(res.status).toBe(401);
    expect(getDb().select().from(users).where(eq(users.username, "mallory")).get()).toBeUndefined();
  });

  test("SSO accounts are not matched by the header", async () => {
    getDb().insert(users).values({ username: "carol@gci.it", authProvider: "oidc", oidcIssuer: "https://idp", oidcSubject: "c", role: "admin" }).run();
    expect((await request({ "Auth-User": "carol", "Auth-Mail": "carol@gci.it" })).status).toBe(401);
  });

  test("both headers are required and must agree", async () => {
    expect((await request({ "Auth-User": "alice" })).status).toBe(401);
    expect((await request({ "Auth-Mail": "alice@gci.it" })).status).toBe(401);
    expect((await request({ "Auth-User": "bob", "Auth-Mail": "alice@gci.it" })).status).toBe(401);
    expect((await request({ "Auth-User": "ALICE", "Auth-Mail": "alice@gci.it" })).status).toBe(200);
  });

  test("disabled users are refused", async () => {
    getDb().update(users).set({ disabled: 1 }).where(eq(users.username, "alice")).run();
    expect((await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it" })).status).toBe(401);
  });

  test("the cookie keeps working while the proxy forwards the same user", async () => {
    const cookie = sessionCookieFrom(await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it" }))!;
    const res = await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it", cookie });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ username: "alice@gci.it", method: "header" });
  });

  test("a different forwarded user replaces the session", async () => {
    const cookie = sessionCookieFrom(await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it" }))!;
    const res = await request({ "Auth-User": "bob", "Auth-Mail": "bob@gci.it", cookie });
    expect(await res.json()).toMatchObject({ username: "bob@gci.it", role: "read-only" });
    expect(sessionCookieFrom(res)).not.toBeNull();
  });

  test("a header session ends once the proxy stops forwarding the user", async () => {
    const cookie = sessionCookieFrom(await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it" }))!;
    expect((await request({ cookie })).status).toBe(401);
    expect((await request({ cookie, "Auth-User": "alice", "Auth-Mail": "alice@gci.it" }, OUTSIDER)).status).toBe(401);
  });

  test("blank, oversized and control-character usernames are ignored", async () => {
    expect((await request({ "Auth-User": "   " })).status).toBe(401);
    expect((await request({ "Auth-User": "a".repeat(300) })).status).toBe(401);
  });

  test("without the variables the header does nothing", async () => {
    delete process.env.LUDASH_HEADER_AUTH_EMAIL_HEADER;
    delete process.env.LUDASH_HEADER_AUTH_USER_HEADER;
    delete process.env.LUDASH_HEADER_AUTH_TRUSTED_PROXIES;
    resetHeaderAuth();
    expect((await request({ "Auth-User": "alice", "Auth-Mail": "alice@gci.it" })).status).toBe(401);
  });
});

describe("header authentication configuration", () => {
  const env = { ...process.env };
  afterEach(() => {
    process.env = { ...env };
    resetHeaderAuth();
  });

  function load(vars: Record<string, string | undefined>) {
    delete process.env.LUDASH_HEADER_AUTH_USER_HEADER;
    delete process.env.LUDASH_HEADER_AUTH_TRUSTED_PROXIES;
    delete process.env.LUDASH_HEADER_AUTH_LOGOUT_URL;
    delete process.env.LUDASH_HEADER_AUTH_EMAIL_HEADER;
    for (const [key, value] of Object.entries(vars)) if (value !== undefined) process.env[key] = value;
    return loadHeaderAuthConfig();
  }

  test("is off by default", () => {
    expect(load({})).toBeNull();
  });

  test("requires trusted proxies when the header is set", () => {
    expect(() => load({ LUDASH_HEADER_AUTH_USER_HEADER: "Auth-User", LUDASH_HEADER_AUTH_EMAIL_HEADER: "Auth-Mail" })).toThrow(/TRUSTED_PROXIES is required/);
    expect(() => load({ LUDASH_HEADER_AUTH_USER_HEADER: "Auth-User", LUDASH_HEADER_AUTH_TRUSTED_PROXIES: "10.0.0.1" })).toThrow(/EMAIL_HEADER is required/);
  });

  test("requires the header name when other variables are set", () => {
    expect(() => load({ LUDASH_HEADER_AUTH_TRUSTED_PROXIES: "10.0.0.1" })).toThrow(/USER_HEADER must be set/);
  });

  test("refuses ranges that trust every address", () => {
    for (const value of ["0.0.0.0/0", "::/0"]) {
      expect(() => load({ LUDASH_HEADER_AUTH_USER_HEADER: "Auth-User", LUDASH_HEADER_AUTH_EMAIL_HEADER: "Auth-Mail", LUDASH_HEADER_AUTH_TRUSTED_PROXIES: value })).toThrow(/every address/);
    }
  });

  test("rejects malformed proxies, header names and logout URLs", () => {
    const base = { LUDASH_HEADER_AUTH_USER_HEADER: "Auth-User", LUDASH_HEADER_AUTH_EMAIL_HEADER: "Auth-Mail", LUDASH_HEADER_AUTH_TRUSTED_PROXIES: "10.0.0.1" };
    expect(() => load({ ...base, LUDASH_HEADER_AUTH_TRUSTED_PROXIES: "proxy.local" })).toThrow(/invalid IP/);
    expect(() => load({ ...base, LUDASH_HEADER_AUTH_TRUSTED_PROXIES: "10.0.0.0/33" })).toThrow(/prefix/);
    expect(() => load({ ...base, LUDASH_HEADER_AUTH_USER_HEADER: "Auth User" })).toThrow(/header name/);
    expect(() => load({ ...base, LUDASH_HEADER_AUTH_LOGOUT_URL: "ftp://x" })).toThrow(/http/);
  });

  test("accepts a valid configuration", () => {
    const config = load({
      LUDASH_HEADER_AUTH_EMAIL_HEADER: "Auth-Mail",
      LUDASH_HEADER_AUTH_USER_HEADER: "Auth-User",
      LUDASH_HEADER_AUTH_TRUSTED_PROXIES: "10.0.0.0/8, 192.168.1.5",
      LUDASH_HEADER_AUTH_LOGOUT_URL: "https://auth.example.com/?logout=1",
    });
    expect(config?.userHeader).toBe("auth-user");
    expect(config?.logoutUrl).toBe("https://auth.example.com/?logout=1");
  });
});
