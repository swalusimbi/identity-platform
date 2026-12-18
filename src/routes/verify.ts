import { Router, Request, Response } from "express";
import { verifyAccessToken, TokenPayload } from "../services/token";
import { hashApiKey, hasScope, shouldUpdateLastUsedAt } from "../services/apiKey";
import { db } from "../db";
import { apiKeys, clients, serviceAccounts, users } from "../db/schema";
import { eq, and } from "drizzle-orm";
import { getServiceAccountPermissions } from "../services/serviceAccount";
import { getUserPermissions } from "../services/session";

const router = Router();

/**
 * POST /auth/verify
 *
 * The key integration point. Your other apps call this to validate tokens
 * without needing the JWT secret.
 *
 * Accepts either:
 *   { token: "eyJ..." }            → JWT verification
 *   { apiKey: "sk_a1b2c3d4_..." }  → API key verification
 *
 * Returns:
 *   { valid: true, user: { id, clientId, email, permissions } }
 *   { valid: true, apiKey: { clientId, scopes } }
 *   { valid: false, error: "...", code: "TOKEN_EXPIRED" }
 */
router.post("/", async (req: Request, res: Response) => {
  const { token, apiKey, audience, requiredPermission } = req.body;

  if (typeof audience !== "string" || audience.length === 0) {
    res.status(400).json({
      valid: false,
      error: "Provide the expected application audience",
      code: "AUDIENCE_REQUIRED",
    });
    return;
  }

  // ─── JWT verification ─────────────────────────────────────
  if (token) {
    let payload: TokenPayload;
    try {
      payload = await verifyAccessToken(token, audience);
    } catch (err: any) {
      res.json({
        valid: false,
        ...(err.code === "ERR_JWT_EXPIRED"
          ? { error: "Token expired", code: "TOKEN_EXPIRED" }
          : { error: "Invalid token", code: "TOKEN_INVALID" }),
      });
      return;
    }

    // Remote verification trades a platform round trip for immediacy
    // (docs/contracts/sessions-and-tokens.md): check live user and
    // client state plus current database permissions.
    const [matched] = await db
      .select({
        id: users.id,
        clientId: users.clientId,
        email: users.email,
      })
      .from(users)
      .innerJoin(
        clients,
        and(
          eq(clients.id, users.clientId),
          eq(clients.clientId, audience),
          eq(clients.isActive, true)
        )
      )
      .where(
        and(
          eq(users.id, payload.sub),
          eq(users.clientId, payload.cid),
          eq(users.isActive, true)
        )
      )
      .limit(1);

    if (!matched) {
      res.json({
        valid: false,
        error: "Invalid token",
        code: "TOKEN_INVALID",
      });
      return;
    }

    const livePermissions = [
      ...new Set(await getUserPermissions(matched.id, matched.clientId)),
    ];

    // Optional: check a specific permission against live grants
    if (requiredPermission && !hasScope(livePermissions, requiredPermission)) {
      res.json({
        valid: true,
        authorized: false,
        error: `Missing permission: ${requiredPermission}`,
        code: "INSUFFICIENT_PERMISSIONS",
      });
      return;
    }

    res.json({
      valid: true,
      authorized: true,
      user: {
        id: matched.id,
        clientId: matched.clientId,
        email: matched.email,
        permissions: livePermissions,
      },
    });
    return;
  }

  // ─── API key verification ─────────────────────────────────
  if (apiKey) {
    const hash = hashApiKey(apiKey);
    const now = new Date();

    // The join binds the key to the audience client AND requires that
    // client (and any owning service account) to be active, so a
    // deactivated tenant or service account stops verifying immediately.
    const [matched] = await db
      .select({
        key: apiKeys,
        serviceAccount: {
          id: serviceAccounts.id,
          name: serviceAccounts.name,
        },
      })
      .from(apiKeys)
      .innerJoin(
        clients,
        and(
          eq(clients.id, apiKeys.clientId),
          eq(clients.clientId, audience),
          eq(clients.isActive, true)
        )
      )
      .leftJoin(
        serviceAccounts,
        and(
          eq(serviceAccounts.id, apiKeys.serviceAccountId),
          eq(serviceAccounts.clientId, apiKeys.clientId),
          eq(serviceAccounts.isActive, true)
        )
      )
      .where(and(eq(apiKeys.keyHash, hash), eq(apiKeys.revoked, false)))
      .limit(1);
    const key = matched?.key;

    if (!key || (key.expiresAt && key.expiresAt < now)) {
      res.json({
        valid: false,
        error: "Invalid or expired API key",
        code: key ? "API_KEY_EXPIRED" : "INVALID_API_KEY",
      });
      return;
    }

    let scopes = key.scopes || [];
    let serviceAccount: { id: string; name: string } | undefined;

    if (key.serviceAccountId) {
      if (!matched.serviceAccount?.id) {
        res.json({ valid: false, error: "Invalid or expired API key", code: "INVALID_API_KEY" });
        return;
      }

      serviceAccount = matched.serviceAccount;
      scopes = await getServiceAccountPermissions(serviceAccount.id, key.clientId);
    }

    // Check scope if required
    if (requiredPermission && !hasScope(scopes, requiredPermission)) {
      res.json({
        valid: true,
        authorized: false,
        error: `API key missing scope: ${requiredPermission}`,
        code: "INSUFFICIENT_SCOPE",
      });
      return;
    }

    // Throttle lastUsedAt writes to at most once per minute (fire-and-forget)
    if (shouldUpdateLastUsedAt(key.lastUsedAt, now)) {
      db.update(apiKeys)
        .set({ lastUsedAt: now })
        .where(eq(apiKeys.id, key.id))
        .execute()
        .catch(() => {});
    }

    res.json({
      valid: true,
      authorized: true,
      apiKey: {
        // Names are not unique within an application, the id is the
        // key's stable identity
        id: key.id,
        clientId: key.clientId,
        name: key.name,
        scopes,
        ...(serviceAccount && {
          serviceAccount: {
            id: serviceAccount.id,
            name: serviceAccount.name,
          },
        }),
      },
    });
    return;
  }

  res.status(400).json({
    valid: false,
    error: "Provide either 'token' or 'apiKey' in request body",
    code: "CREDENTIAL_REQUIRED",
  });
});

export default router;
