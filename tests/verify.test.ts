import { describe, it, expect, beforeAll } from "vitest";
import request from "supertest";
import app from "../src/app";
import {
  createTestClient,
  registerTestUser,
  seedDefaultRole,
  TestClient,
  TestUser,
} from "./helpers";

const ADMIN_KEY = process.env.ADMIN_KEY!;

describe("POST /auth/verify", () => {
  let client: TestClient;
  let user: TestUser;

  beforeAll(async () => {
    client = await createTestClient("verify-app");
    await seedDefaultRole(client.id, [
      { resource: "reports", action: "read" },
    ]);
    user = await registerTestUser(client, "verify@example.com");
  });

  it("verifies a valid access token", async () => {
    const res = await request(app)
      .post("/auth/verify")
      .send({ token: user.accessToken, audience: client.clientId });

    expect(res.status).toBe(200);
    expect(res.body.valid).toBe(true);
    expect(res.body.authorized).toBe(true);
    expect(res.body.user).toMatchObject({
      id: user.id,
      email: "verify@example.com",
      permissions: ["reports:read"],
    });
  });

  it("rejects a garbage token without an exception", async () => {
    const res = await request(app)
      .post("/auth/verify")
      .send({ token: "eyJ.garbage.token", audience: client.clientId });

    expect(res.status).toBe(200);
    expect(res.body.valid).toBe(false);
    expect(res.body.code).toBe("TOKEN_INVALID");
  });

  it("reports authorized=true when the required permission is held", async () => {
    const res = await request(app)
      .post("/auth/verify")
      .send({
        token: user.accessToken,
        audience: client.clientId,
        requiredPermission: "reports:read",
      });

    expect(res.body).toMatchObject({ valid: true, authorized: true });
  });

  it("reports authorized=false when the permission is missing", async () => {
    const res = await request(app)
      .post("/auth/verify")
      .send({
        token: user.accessToken,
        audience: client.clientId,
        requiredPermission: "reports:write",
      });

    expect(res.body.valid).toBe(true);
    expect(res.body.authorized).toBe(false);
    expect(res.body.code).toBe("INSUFFICIENT_PERMISSIONS");
  });

  it("requires either token or apiKey", async () => {
    const res = await request(app)
      .post("/auth/verify")
      .send({ audience: client.clientId });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("CREDENTIAL_REQUIRED");
  });

  it("requires the expected application audience", async () => {
    const res = await request(app)
      .post("/auth/verify")
      .send({ token: user.accessToken });

    expect(res.status).toBe(400);
    expect(res.body.valid).toBe(false);
    expect(res.body.code).toBe("AUDIENCE_REQUIRED");
  });

  it("rejects a valid token issued to another application", async () => {
    const other = await createTestClient("verify-other-app");
    const res = await request(app)
      .post("/auth/verify")
      .send({ token: user.accessToken, audience: other.clientId });

    expect(res.status).toBe(200);
    expect(res.body.valid).toBe(false);
    expect(res.body.code).toBe("TOKEN_INVALID");
  });

  it("names an unknown API key", async () => {
    const res = await request(app)
      .post("/auth/verify")
      .send({ apiKey: "sk_not_a_real_key", audience: client.clientId });

    expect(res.body).toMatchObject({ valid: false, code: "INVALID_API_KEY" });
  });

  it("rejects a valid JWT immediately when the user is deactivated", async () => {
    const liveClient = await createTestClient("verify-live-user-app");
    await seedDefaultRole(liveClient.id, [
      { resource: "users", action: "write" },
    ]);
    const admin = await registerTestUser(liveClient, "verify-admin@example.com");
    const member = await registerTestUser(liveClient, "verify-member@example.com");

    const before = await request(app)
      .post("/auth/verify")
      .send({ token: member.accessToken, audience: liveClient.clientId });
    expect(before.body.valid).toBe(true);

    const deactivate = await request(app)
      .patch(`/users/${member.id}`)
      .set("Authorization", `Bearer ${admin.accessToken}`)
      .send({ isActive: false });
    expect(deactivate.status).toBe(200);

    const revoked = await request(app)
      .post("/auth/verify")
      .send({ token: member.accessToken, audience: liveClient.clientId });
    expect(revoked.status).toBe(200);
    expect(revoked.body).toMatchObject({
      valid: false,
      code: "TOKEN_INVALID",
    });

    // Reactivating restores remote verification for the still-unexpired token
    await request(app)
      .patch(`/users/${member.id}`)
      .set("Authorization", `Bearer ${admin.accessToken}`)
      .send({ isActive: true });

    const restored = await request(app)
      .post("/auth/verify")
      .send({ token: member.accessToken, audience: liveClient.clientId });
    expect(restored.body.valid).toBe(true);
  });

  it("rejects a valid JWT immediately when the client is deactivated", async () => {
    const liveClient = await createTestClient("verify-live-client-app");
    const member = await registerTestUser(liveClient, "verify-client-user@example.com");

    const before = await request(app)
      .post("/auth/verify")
      .send({ token: member.accessToken, audience: liveClient.clientId });
    expect(before.body.valid).toBe(true);

    const deactivate = await request(app)
      .patch(`/clients/${liveClient.id}`)
      .set("X-Admin-Key", ADMIN_KEY)
      .send({ isActive: false });
    expect(deactivate.status).toBe(200);

    const blocked = await request(app)
      .post("/auth/verify")
      .send({ token: member.accessToken, audience: liveClient.clientId });
    expect(blocked.status).toBe(200);
    expect(blocked.body).toMatchObject({
      valid: false,
      code: "TOKEN_INVALID",
    });

    await request(app)
      .patch(`/clients/${liveClient.id}`)
      .set("X-Admin-Key", ADMIN_KEY)
      .send({ isActive: true });

    const restored = await request(app)
      .post("/auth/verify")
      .send({ token: member.accessToken, audience: liveClient.clientId });
    expect(restored.body.valid).toBe(true);
  });

  it("evaluates and returns live database permissions instead of stale JWT claims", async () => {
    const liveClient = await createTestClient("verify-live-perms-app");
    await seedDefaultRole(liveClient.id, [
      { resource: "roles", action: "write" },
    ]);
    const admin = await registerTestUser(liveClient, "verify-rbac-admin@example.com");
    const member = await registerTestUser(liveClient, "verify-rbac-member@example.com");
    const authHeader = { Authorization: `Bearer ${admin.accessToken}` };

    const perm = await request(app)
      .post("/roles/permissions")
      .set(authHeader)
      .send({ resource: "payouts", action: "approve" });
    expect(perm.status).toBe(201);

    const role = await request(app)
      .post("/roles")
      .set(authHeader)
      .send({ name: "approver", permissionIds: [perm.body.id] });
    expect(role.status).toBe(201);

    // Grant role without refreshing member's JWT
    const assign = await request(app)
      .post("/roles/assign")
      .set(authHeader)
      .send({ userId: member.id, roleId: role.body.id });
    expect(assign.status).toBe(200);

    const afterGrant = await request(app)
      .post("/auth/verify")
      .send({
        token: member.accessToken,
        audience: liveClient.clientId,
        requiredPermission: "payouts:approve",
      });
    expect(afterGrant.body).toMatchObject({
      valid: true,
      authorized: true,
    });
    expect(afterGrant.body.user.permissions).toContain("payouts:approve");

    // Revoke role without refreshing member's JWT
    const revoke = await request(app)
      .post("/roles/revoke")
      .set(authHeader)
      .send({ userId: member.id, roleId: role.body.id });
    expect(revoke.status).toBe(200);

    const afterRevokeCheck = await request(app)
      .post("/auth/verify")
      .send({
        token: member.accessToken,
        audience: liveClient.clientId,
        requiredPermission: "payouts:approve",
      });
    expect(afterRevokeCheck.body).toMatchObject({
      valid: true,
      authorized: false,
      code: "INSUFFICIENT_PERMISSIONS",
    });

    const afterRevokeList = await request(app)
      .post("/auth/verify")
      .send({
        token: member.accessToken,
        audience: liveClient.clientId,
      });
    expect(afterRevokeList.body.valid).toBe(true);
    expect(afterRevokeList.body.user.permissions).not.toContain("payouts:approve");
  });
});
