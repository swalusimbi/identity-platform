import { Request, Response, NextFunction } from "express";
import { verifyAccessToken, TokenPayload } from "../services/token";
import { hashApiKey, shouldUpdateLastUsedAt } from "../services/apiKey";
import { db } from "../db";
import { apiKeys, clients, serviceAccounts } from "../db/schema";
import { eq, and } from "drizzle-orm";
import { AppError } from "../utils/errors";
import { getServiceAccountPermissions } from "../services/serviceAccount";

// Extend Express Request to carry auth context
declare global {
  namespace Express {
    interface IdentityPlatformUser extends TokenPayload {}

    interface Request {
      user?: IdentityPlatformUser;
      apiKey?: {
        id: string;
        clientId: string;
        scopes: string[];
        serviceAccountId?: string;
        serviceAccountName?: string;
      };
    }
  }
}

/**
 * Client UUID of the authenticated principal, whether the request
 * carries a JWT (req.user) or an API key (req.apiKey)
 */
export function authenticatedClientId(req: Request): string {
  const clientId = req.user?.cid ?? req.apiKey?.clientId;
  if (!clientId) throw AppError.unauthorized("Authentication required", "UNAUTHENTICATED");
  return clientId;
}

/**
 * Authenticate via Bearer token (JWT) or API key (sk_...)
 * Populates req.user (JWT) or req.apiKey (API key)
 */
export async function authenticate(
  req: Request,
  _res: Response,
  next: NextFunction
) {
  const authHeader = req.headers.authorization;
  if (!authHeader) throw AppError.unauthorized("Missing authorization header", "UNAUTHENTICATED");

  const match = authHeader.trim().match(/^(Bearer|ApiKey)\s+(\S+)$/i);
  if (!match) {
    throw AppError.unauthorized(
      "Invalid authorization scheme. Use: Bearer <jwt> or ApiKey <key>",
      "INVALID_AUTHORIZATION"
    );
  }

  const scheme = match[1].toLowerCase();
  const token = match[2];

  if (scheme === "bearer") {
    // JWT authentication
    try {
      req.user = await verifyAccessToken(token) as Express.IdentityPlatformUser;
      return next();
    } catch (err) {
      // Only an expired token is worth a refresh. Tampered, foreign or
      // malformed tokens never become valid, so they get their own code.
      if ((err as { code?: string }).code === "ERR_JWT_EXPIRED") {
        throw AppError.unauthorized("Token expired", "TOKEN_EXPIRED");
      }
      throw AppError.unauthorized("Invalid token", "TOKEN_INVALID");
    }
  }

  if (scheme === "apikey") {
    // API key authentication — single joined lookup across key, active client
    // and optional active service account.
    const hash = hashApiKey(token);
    const now = new Date();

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
        and(eq(clients.id, apiKeys.clientId), eq(clients.isActive, true))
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
    if (!key) throw AppError.unauthorized("Invalid API key", "INVALID_API_KEY");
    if (key.expiresAt && key.expiresAt < now)
      throw AppError.unauthorized("API key expired", "API_KEY_EXPIRED");

    let scopes = key.scopes || [];
    let serviceAccountName: string | undefined;

    if (key.serviceAccountId) {
      if (!matched.serviceAccount?.id) {
        throw AppError.unauthorized("Invalid API key", "INVALID_API_KEY");
      }
      scopes = await getServiceAccountPermissions(
        matched.serviceAccount.id,
        key.clientId
      );
      serviceAccountName = matched.serviceAccount.name;
    }

    // Throttle lastUsedAt writes to at most once per minute (fire-and-forget)
    if (shouldUpdateLastUsedAt(key.lastUsedAt, now)) {
      db.update(apiKeys)
        .set({ lastUsedAt: now })
        .where(eq(apiKeys.id, key.id))
        .execute()
        .catch(() => {}); // Non-blocking
    }

    req.apiKey = {
      id: key.id,
      clientId: key.clientId,
      scopes,
      serviceAccountId: key.serviceAccountId ?? undefined,
      serviceAccountName,
    };
    return next();
  }

  throw AppError.unauthorized("Invalid authorization scheme. Use: Bearer <jwt> or ApiKey <key>", "INVALID_AUTHORIZATION");
}

/**
 * Optional auth — doesn't throw if no token, but populates if present
 */
export async function optionalAuth(
  req: Request,
  res: Response,
  next: NextFunction
) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return next();

  try {
    await authenticate(req, res, next);
  } catch {
    next(); // Silently continue without auth
  }
}
