import { describe, it, expect } from "vitest";
import { db } from "../src/db";
import { accountTokens, auditLogs, refreshTokens } from "../src/db/schema";
import { eq } from "drizzle-orm";
import {
  cleanupExpiredAccountTokens,
  cleanupExpiredAuditLogs,
  cleanupExpiredRefreshTokens,
} from "../src/jobs/cleanup";
import { hashToken } from "../src/services/token";
import { createTestClient, registerTestUser } from "./helpers";

const DAY_MS = 24 * 60 * 60 * 1000;

describe("refresh token cleanup", () => {
  it("removes tokens expired beyond retention in batches and keeps the rest", async () => {
    const client = await createTestClient("cleanup-app");
    const user = await registerTestUser(client, "cleanup@example.com");

    const insert = (name: string, expiresAt: Date, revoked = false) =>
      db.insert(refreshTokens).values({
        userId: user.id,
        tokenHash: hashToken(`cleanup-${name}`),
        expiresAt,
        revoked,
      });

    for (let i = 0; i < 5; i += 1) {
      await insert(`ancient-${i}`, new Date(Date.now() - (31 + i) * DAY_MS));
    }
    await insert("recent-expired", new Date(Date.now() - 1 * DAY_MS));
    await insert("revoked-active", new Date(Date.now() + 5 * DAY_MS), true);

    // Small batch size forces multiple batched CTE deletes
    const removed = await cleanupExpiredRefreshTokens(2);
    expect(removed).toBeGreaterThanOrEqual(5);

    const remaining = await db
      .select({ tokenHash: refreshTokens.tokenHash })
      .from(refreshTokens)
      .where(eq(refreshTokens.userId, user.id));
    const hashes = remaining.map((r) => r.tokenHash);

    // All long-expired rows are gone
    for (let i = 0; i < 5; i += 1) {
      expect(hashes).not.toContain(hashToken(`cleanup-ancient-${i}`));
    }
    // Recently expired row is retained for the retention window
    expect(hashes).toContain(hashToken("cleanup-recent-expired"));
    // Revoked but unexpired row survives, replay detection needs it
    expect(hashes).toContain(hashToken("cleanup-revoked-active"));
  });

  it("removes stale account tokens and audit logs in batches", async () => {
    const client = await createTestClient("cleanup-batch-app");
    const user = await registerTestUser(client, "cleanup-batch@example.com");

    for (let i = 0; i < 3; i += 1) {
      await db.insert(accountTokens).values({
        userId: user.id,
        purpose: "password_reset",
        tokenHash: hashToken(`stale-acct-${i}`),
        expiresAt: new Date(Date.now() - 35 * DAY_MS),
      });
    }
    await db.insert(accountTokens).values({
      userId: user.id,
      purpose: "password_reset",
      tokenHash: hashToken("fresh-acct"),
      expiresAt: new Date(Date.now() + DAY_MS),
    });

    const removedAcct = await cleanupExpiredAccountTokens(2);
    expect(removedAcct).toBeGreaterThanOrEqual(3);

    const remainingAcct = await db
      .select({ tokenHash: accountTokens.tokenHash })
      .from(accountTokens)
      .where(eq(accountTokens.userId, user.id));
    expect(remainingAcct.map((r) => r.tokenHash)).toEqual([hashToken("fresh-acct")]);

    for (let i = 0; i < 3; i += 1) {
      await db.insert(auditLogs).values({
        clientId: client.id,
        action: "cleanup.old",
        actorType: "operator",
        createdAt: new Date(Date.now() - 400 * DAY_MS),
      });
    }

    const removedAudit = await cleanupExpiredAuditLogs(2);
    expect(removedAudit).toBeGreaterThanOrEqual(3);

    const remainingAudit = await db
      .select({ action: auditLogs.action })
      .from(auditLogs)
      .where(eq(auditLogs.clientId, client.id));
    expect(remainingAudit.map((r) => r.action)).not.toContain("cleanup.old");
  });
});
