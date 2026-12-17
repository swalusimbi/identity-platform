import express from "express";
import cors from "cors";
import helmet from "helmet";
import path from "path";
import { env } from "./utils/env";
import { AppError, errorHandler } from "./utils/errors";
import { redis } from "./db/redis";
import { sql } from "./db";

// Routes
import authRoutes from "./routes/auth";
import accountRoutes from "./routes/account";
import verifyRoutes from "./routes/verify";
import rolesRoutes from "./routes/roles";
import usersRoutes from "./routes/users";
import apiKeysRoutes from "./routes/apiKeys";
import serviceAccountsRoutes from "./routes/serviceAccounts";
import auditRoutes from "./routes/audit";
import sessionsRoutes from "./routes/sessions";
import clientsRoutes from "./routes/clients";
import oauthRoutes from "./routes/oauth";
import jwksRoutes from "./routes/jwks";
import docsRoutes from "./routes/docs";

const app = express();
const adminConsoleDir = path.resolve(process.cwd(), "public/admin");

// ─── Global middleware ────────────────────────────────────────────

/**
 * Parse CORS_ORIGINS into the shape the cors package expects.
 * "*.example.com" becomes an anchored subdomain regex (HTTPS only in
 * production, HTTP/HTTPS with optional port outside production);
 * anything else is matched as an exact origin. Empty entries are ignored.
 */
export function corsOrigins(
  value: string,
  isProduction: boolean = env.NODE_ENV === "production"
): (string | RegExp)[] {
  const results: (string | RegExp)[] = [];

  for (const raw of value.split(",")) {
    const origin = raw.trim();
    if (!origin) continue;

    if (origin.startsWith("*.")) {
      const host = origin.slice(2).toLowerCase();
      if (!host) continue;
      const escaped = host.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      results.push(
        isProduction
          ? new RegExp(`^https:\\/\\/([a-z0-9-]+\\.)+${escaped}$`)
          : new RegExp(`^https?:\\/\\/([a-z0-9-]+\\.)+${escaped}(:\\d+)?$`)
      );
      continue;
    }

    results.push(origin);
  }

  return results;
}

// Any port on the local machine, for frontends under development
const localOrigin = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/;

export function resolveAllowedOrigins(
  corsOriginsValue: string | undefined,
  nodeEnv: string
): (string | RegExp)[] | false {
  const isProduction = nodeEnv === "production";
  const configured = corsOriginsValue
    ? corsOrigins(corsOriginsValue, isProduction)
    : [];

  if (!isProduction) {
    return [localOrigin, ...configured];
  }

  return configured.length > 0 ? configured : false;
}

// Outside production local origins are allowed on top of the configured
// ones. In production only the configured origins are, or none when
// CORS_ORIGINS is unset.
const allowedOrigins = resolveAllowedOrigins(env.CORS_ORIGINS, env.NODE_ENV);

app.use(helmet());
app.use(cors({ origin: allowedOrigins, credentials: true }));
app.use(express.json({ limit: "16kb" }));

// Trust proxy (behind Nginx)
app.set("trust proxy", 1);

// ─── Health check ─────────────────────────────────────────────────

app.get("/admin", (_req, res) => {
  res.sendFile(path.join(adminConsoleDir, "index.html"));
});

app.use("/admin", express.static(adminConsoleDir));

app.get("/health", async (_req, res) => {
  const checks: Record<string, string> = { status: "ok" };

  try {
    await redis.ping();
    checks.redis = "ok";
  } catch {
    checks.redis = "down";
  }

  try {
    await sql`select 1`;
    checks.database = "ok";
  } catch {
    checks.database = "down";
  }

  const allOk = Object.values(checks).every((v) => v === "ok");
  res.status(allOk ? 200 : 503).json(checks);
});

// ─── Routes ───────────────────────────────────────────────────────

app.use("/auth", authRoutes);
app.use("/auth", accountRoutes);
app.use("/auth/oauth", oauthRoutes);
app.use("/auth/verify", verifyRoutes);
app.use("/roles", rolesRoutes);
app.use("/users", usersRoutes);
app.use("/api-keys", apiKeysRoutes);
app.use("/service-accounts", serviceAccountsRoutes);
app.use("/audit", auditRoutes);
app.use("/sessions", sessionsRoutes);
app.use("/clients", clientsRoutes);
app.use(jwksRoutes);
app.use(docsRoutes);

// Anything no route claimed gets JSON like every other error, rather
// than express's HTML page
app.use((_req, _res) => {
  throw AppError.notFound("Route not found", "ROUTE_NOT_FOUND");
});

// ─── Error handler (must be last) ─────────────────────────────────

app.use(errorHandler);

export default app;
