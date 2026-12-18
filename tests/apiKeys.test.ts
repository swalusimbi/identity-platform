import { describe, it, expect, beforeAll } from "vitest";
import request from "supertest";
import app from "../src/app";
import { hasScope, shouldUpdateLastUsedAt } from "../src/services/apiKey";
import { createConcurrencyGate } from "../src/services/password";
import { AppError } from "../src/utils/errors";
import {
  createTestClient,
  registerTestUser,
  seedDefaultRole,
  TestClient,
  TestUser,
} from "./helpers";

describe("API keys", () => {
  let client: TestClient;
  let admin: TestUser;

  beforeAll(async () => {
    client = await createTestClient("apikeys-app");
    await seedDefaultRole(client.id, [
      { resource: "api-keys", action: "read" },
      { resource: "api-keys", action: "write" },
      { resource: "deploys", action: "write" },
      { resource: "meters", action: "*" },
      { resource: "roles", action: "read" },
    ]);
    admin = await registerTestUser(client, "apikeys-admin@example.com");
  });

  const auth = (token: string) => ({ Authorization: `Bearer ${token}` });

  it("creates a key, shows it once and lists only the prefix", async () => {
    const res = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "ci-key", scopes: ["deploys:write"] });

    expect(res.status).toBe(201);
    expect(res.body.key).toMatch(/^sk_/);
    expect(res.body.keyPrefix).toMatch(/^sk_/);
    expect(res.body.key.startsWith(res.body.keyPrefix)).toBe(true);

    const list = await request(app)
      .get("/api-keys")
      .set(auth(admin.accessToken));
    expect(list.status).toBe(200);
    const listed = list.body.find((k: { id: string }) => k.id === res.body.id);
    expect(listed).toBeTruthy();
    expect(listed.key).toBeUndefined();
    expect(listed.keyHash).toBeUndefined();
  });

  it("verifies an API key and enforces scopes", async () => {
    const created = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "scoped-key", scopes: ["meters:read"] });
    const key = created.body.key;

    const ok = await request(app)
      .post("/auth/verify")
      .send({
        apiKey: key,
        audience: client.clientId,
        requiredPermission: "meters:read",
      });
    expect(ok.body).toMatchObject({ valid: true, authorized: true });
    expect(ok.body.apiKey.scopes).toEqual(["meters:read"]);

    // The verify answer names the key by the same id the listing shows
    const list = await request(app).get("/api-keys").set(auth(admin.accessToken));
    const listed = list.body.find((k: { name: string }) => k.name === "scoped-key");
    expect(ok.body.apiKey.id).toBe(created.body.id);
    expect(ok.body.apiKey.id).toBe(listed.id);

    const denied = await request(app)
      .post("/auth/verify")
      .send({
        apiKey: key,
        audience: client.clientId,
        requiredPermission: "meters:write",
      });
    expect(denied.body.valid).toBe(true);
    expect(denied.body.authorized).toBe(false);

    const other = await createTestClient("apikeys-other-app");
    const wrongAudience = await request(app)
      .post("/auth/verify")
      .send({ apiKey: key, audience: other.clientId });
    expect(wrongAudience.body.valid).toBe(false);
  });

  it("supports wildcard scopes", async () => {
    const created = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "wildcard-key", scopes: ["meters:*"] });

    const ok = await request(app)
      .post("/auth/verify")
      .send({
        apiKey: created.body.key,
        audience: client.clientId,
        requiredPermission: "meters:write",
      });
    expect(ok.body).toMatchObject({ valid: true, authorized: true });
  });

  it("rejects a revoked key", async () => {
    const created = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "doomed-key" });

    const del = await request(app)
      .delete(`/api-keys/${created.body.id}`)
      .set(auth(admin.accessToken));
    expect(del.status).toBe(200);

    const verify = await request(app)
      .post("/auth/verify")
      .send({ apiKey: created.body.key, audience: client.clientId });
    expect(verify.body.valid).toBe(false);
  });

  it("serves client scoped routes to ApiKey principals", async () => {
    const created = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "roles-reader-key", scopes: ["roles:read"] });

    // Used to crash with a 500 because handlers read req.user!.cid
    const res = await request(app)
      .get("/roles")
      .set("Authorization", `ApiKey ${created.body.key}`);
    expect(res.status).toBe(200);
    expect(res.body.map((r: { name: string }) => r.name)).toContain("default");
  });

  it("authenticates requests with the ApiKey scheme", async () => {
    const created = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "auth-scheme-key", scopes: ["api-keys:read"] });

    // /api-keys list uses req.user (JWT) internally, so exercise the
    // middleware through a key lacking the scope instead
    const denied = await request(app)
      .post("/api-keys")
      .set("Authorization", `ApiKey ${created.body.key}`)
      .send({ name: "should-fail" });
    expect(denied.status).toBe(403);
    expect(denied.body.code).toBe("INSUFFICIENT_SCOPE");
  });

  it("blocks users without api-keys:write from creating keys", async () => {
    const other = await createTestClient("apikeys-unpriv-app");
    const peon = await registerTestUser(other, "apikeys-peon@example.com");

    const res = await request(app)
      .post("/api-keys")
      .set(auth(peon.accessToken))
      .send({ name: "sneaky-key" });
    expect(res.status).toBe(403);
  });

  it("attenuates plain API key scopes to the caller's permissions", async () => {
    // Caller lacks global wildcard, audit:read and deploys:*
    const starDenied = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "superkey-attempt", scopes: ["*"] });
    expect(starDenied.status).toBe(403);
    expect(starDenied.body.code).toBe("INSUFFICIENT_PERMISSIONS");

    const auditDenied = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "audit-attempt", scopes: ["audit:read"] });
    expect(auditDenied.status).toBe(403);
    expect(auditDenied.body.code).toBe("INSUFFICIENT_PERMISSIONS");

    const wildcardDenied = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "wildcard-attempt", scopes: ["deploys:*"] });
    expect(wildcardDenied.status).toBe(403);
    expect(wildcardDenied.body.code).toBe("INSUFFICIENT_PERMISSIONS");

    const emptyScope = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "empty-scope", scopes: [""] });
    expect(emptyScope.status).toBe(400);

    // An API key with api-keys:write and meters:* can delegate meters:read and meters:*, not * or roles:read
    const delegator = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "delegator-key", scopes: ["api-keys:write", "meters:*"] });
    expect(delegator.status).toBe(201);
    const keyHeader = { Authorization: `ApiKey ${delegator.body.key}` };

    const narrow = await request(app)
      .post("/api-keys")
      .set(keyHeader)
      .send({ name: "narrow-meter-key", scopes: ["meters:read"] });
    expect(narrow.status).toBe(201);

    const sameWildcard = await request(app)
      .post("/api-keys")
      .set(keyHeader)
      .send({ name: "same-meter-wildcard", scopes: ["meters:*"] });
    expect(sameWildcard.status).toBe(201);

    const keyStarDenied = await request(app)
      .post("/api-keys")
      .set(keyHeader)
      .send({ name: "key-star-attempt", scopes: ["*"] });
    expect(keyStarDenied.status).toBe(403);
    expect(keyStarDenied.body.code).toBe("INSUFFICIENT_SCOPE");

    const keyOtherDenied = await request(app)
      .post("/api-keys")
      .set(keyHeader)
      .send({ name: "key-roles-attempt", scopes: ["roles:read"] });
    expect(keyOtherDenied.status).toBe(403);
    expect(keyOtherDenied.body.code).toBe("INSUFFICIENT_SCOPE");

    // Scope matching stays strictly transitive (*:* must never satisfy *)
    expect(hasScope(["*:*"], "*")).toBe(false);
    expect(hasScope(["meters:*"], "*")).toBe(false);
    expect(hasScope(["*"], "*")).toBe(true);
  });

  it("normalizes Authorization scheme case and whitespace", async () => {
    const keyRes = await request(app)
      .post("/api-keys")
      .set("Authorization", `  bearer   ${admin.accessToken}  `)
      .send({ name: "normalized-header-key", scopes: ["roles:read"] });
    expect(keyRes.status).toBe(201);

    const apiKeyOk = await request(app)
      .get("/roles")
      .set("Authorization", `  apikey   ${keyRes.body.key}  `);
    expect(apiKeyOk.status).toBe(200);

    const extraToken = await request(app)
      .get("/roles")
      .set("Authorization", `Bearer ${admin.accessToken} extra`);
    expect(extraToken.status).toBe(401);
    expect(extraToken.body.code).toBe("INVALID_AUTHORIZATION");
  });

  it("throttles api_keys.last_used_at updates to once per minute", async () => {
    const now = new Date("2026-12-18T12:00:00.000Z");
    expect(shouldUpdateLastUsedAt(null, now)).toBe(true);
    expect(shouldUpdateLastUsedAt(new Date(now.getTime() - 10_000), now)).toBe(false);
    expect(shouldUpdateLastUsedAt(new Date(now.getTime() - 60_000), now)).toBe(true);

    const created = await request(app)
      .post("/api-keys")
      .set(auth(admin.accessToken))
      .send({ name: "throttle-key", scopes: ["roles:read"] });
    expect(created.status).toBe(201);

    // First verify sets last_used_at
    const first = await request(app)
      .post("/auth/verify")
      .send({ apiKey: created.body.key, audience: client.clientId });
    expect(first.body.valid).toBe(true);

    const { db } = await import("../src/db");
    const { apiKeys } = await import("../src/db/schema");
    const { eq } = await import("drizzle-orm");
    const recentStamp = new Date(Date.now() - 5_000);
    await db
      .update(apiKeys)
      .set({ lastUsedAt: recentStamp })
      .where(eq(apiKeys.id, created.body.id));

    // Second verify within 60s must leave last_used_at unchanged
    const second = await request(app)
      .post("/auth/verify")
      .send({ apiKey: created.body.key, audience: client.clientId });
    expect(second.body.valid).toBe(true);
    await new Promise((r) => setTimeout(r, 50));

    const [row] = await db
      .select({ lastUsedAt: apiKeys.lastUsedAt })
      .from(apiKeys)
      .where(eq(apiKeys.id, created.body.id));
    expect(row.lastUsedAt?.getTime()).toBe(recentStamp.getTime());
  });

  it("bounds concurrent Argon2 work and fast-fails overflow with 503 SERVICE_BUSY", async () => {
    const gate = createConcurrencyGate(2, 1);
    const releases: Array<() => void> = [];
    let active = 0;
    let maxSeen = 0;

    const hold = () =>
      gate(async () => {
        active += 1;
        maxSeen = Math.max(maxSeen, active);
        await new Promise<void>((resolve) => releases.push(resolve));
        active -= 1;
        return "ok";
      });

    const p1 = hold();
    const p2 = hold();
    const p3 = hold(); // queued (1/1)

    // 4th exceeds queue cap and fails fast with 503 SERVICE_BUSY
    await expect(hold()).rejects.toMatchObject({
      statusCode: 503,
      code: "SERVICE_BUSY",
    });
    expect(
      await hold().catch((err) => err instanceof AppError)
    ).toBe(true);

    expect(maxSeen).toBe(2);
    while (releases.length > 0 || active > 0) {
      const next = releases.shift();
      if (next) next();
      await new Promise((r) => setTimeout(r, 5));
    }

    await expect(Promise.all([p1, p2, p3])).resolves.toEqual(["ok", "ok", "ok"]);
    expect(maxSeen).toBe(2);
  });
});
