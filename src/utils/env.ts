import "dotenv/config";
import { z } from "zod";

const envSchema = z
  .object({
    PORT: z.coerce.number().default(5300),
    // Interface to listen on. Unset listens on all of them, which
    // containers need. Set 127.0.0.1 when a proxy on the same host is
    // the only intended way in.
    BIND_HOST: z
      .string()
      .optional()
      .transform((v) => v || undefined),
    NODE_ENV: z.enum(["development", "production"]).default("development"),
    DATABASE_URL: z.string().url(),
    REDIS_URL: z.string().default("redis://localhost:6379/3"),

    // JWT signing. Prefer EdDSA keys for local verification via JWKS.
    JWT_SECRET: z.string().min(32),
    JWT_PRIVATE_KEY: z.string().optional(),
    JWT_PUBLIC_KEY: z.string().optional(),
    JWT_KEY_ID: z.string().default("identity-platform-v1"),
    // Optional previous public key + key id for zero-downtime key rotation.
    // Published alongside the current key in JWKS and accepted by platform verification.
    JWT_PREVIOUS_PUBLIC_KEY: z
      .string()
      .optional()
      .transform((v) => v || undefined),
    JWT_PREVIOUS_KEY_ID: z
      .string()
      .optional()
      .transform((v) => v || undefined),
    JWT_ISSUER: z.string().optional(),
    JWT_ACCESS_EXPIRY: z
      .string()
      .regex(
        /^[1-9]\d*[smhd]$/,
        "JWT_ACCESS_EXPIRY must be a positive duration like 15m, 1h or 900s"
      )
      .default("15m"),
    JWT_REFRESH_EXPIRY_DAYS: z.coerce.number().default(7),
    REFRESH_RETRY_GRACE_SECONDS: z.coerce.number().int().min(1).max(60).default(10),

    // Accept legacy HS256 access tokens for verification. Off by
    // default: once EdDSA keys are configured, HS256 is a migration
    // only concern and every deployment past that migration should
    // leave this disabled. Ignored when no asymmetric keys exist, since
    // that development mode signs and must verify HS256.
    ALLOW_LEGACY_HS256: z
      .string()
      .optional()
      .transform((v) => v === "true" || v === "1"),

    // Browser origins allowed by CORS, comma separated. Entries like
    // *.example.com allow all subdomains. When unset, cross-origin
    // browser requests are refused in production. Development also
    // allows localhost origins on any port.
    CORS_ORIGINS: z.string().optional(),

    // Admin key for client registration
    ADMIN_KEY: z.string().min(1),

    // Audit rows older than this are pruned by the daily cleanup job
    AUDIT_RETENTION_DAYS: z.coerce.number().default(365),

    // Outgoing email for password reset and verification.
    // console logs mails, smtp delivers them, memory buffers them for tests.
    MAIL_PROVIDER: z.enum(["console", "smtp", "memory"]).default("console"),
    SMTP_URL: z.string().optional(),
    MAIL_FROM: z.string().default("Identity Platform <no-reply@localhost>"),

    // OAuth providers (optional — enable as needed)
    GOOGLE_CLIENT_ID: z.string().optional(),
    GOOGLE_CLIENT_SECRET: z.string().optional(),
    GITHUB_CLIENT_ID: z.string().optional(),
    GITHUB_CLIENT_SECRET: z.string().optional(),

    // Service URL (for OAuth callbacks and the default JWT issuer)
    SERVICE_URL: z.string().default("http://localhost:5300"),
  })
  .refine(
    (value) => Boolean(value.JWT_PRIVATE_KEY) === Boolean(value.JWT_PUBLIC_KEY),
    "JWT_PRIVATE_KEY and JWT_PUBLIC_KEY must be configured together"
  )
  .refine(
    (value) =>
      Boolean(value.JWT_PREVIOUS_PUBLIC_KEY) === Boolean(value.JWT_PREVIOUS_KEY_ID),
    "JWT_PREVIOUS_PUBLIC_KEY and JWT_PREVIOUS_KEY_ID must be configured together"
  )
  .refine(
    (value) =>
      !value.JWT_PREVIOUS_PUBLIC_KEY || Boolean(value.JWT_PUBLIC_KEY),
    "JWT_PREVIOUS_PUBLIC_KEY requires JWT_PRIVATE_KEY and JWT_PUBLIC_KEY"
  )
  .refine(
    (value) =>
      !value.JWT_PREVIOUS_KEY_ID || value.JWT_PREVIOUS_KEY_ID !== value.JWT_KEY_ID,
    "JWT_PREVIOUS_KEY_ID must differ from JWT_KEY_ID"
  )
  .refine(
    (value) => value.MAIL_PROVIDER !== "smtp" || Boolean(value.SMTP_URL),
    "SMTP_URL is required when MAIL_PROVIDER is smtp"
  )
  // The HS256 fallback exists for trying things out, never for real
  // deployments: production refuses to start without signing keys
  .refine(
    (value) => value.NODE_ENV !== "production" || Boolean(value.JWT_PRIVATE_KEY),
    "JWT_PRIVATE_KEY and JWT_PUBLIC_KEY are required in production, the HS256 fallback is development only"
  );

export function parseEnv(
  source: Record<string, string | undefined>
): z.infer<typeof envSchema> {
  return envSchema.parse(source);
}

export const env = parseEnv(process.env);
export type Env = z.infer<typeof envSchema>;

// Issuer baked into and required from every JWT. Defaults to the
// service hostname so each deployment gets its own issuer.
export const jwtIssuer = env.JWT_ISSUER ?? new URL(env.SERVICE_URL).hostname;
