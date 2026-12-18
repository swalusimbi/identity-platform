import {
  SignJWT,
  jwtVerify,
  JWTPayload,
  importPKCS8,
  importSPKI,
  exportJWK,
  decodeProtectedHeader,
  JWK,
  CryptoKey,
} from "jose";
import { randomBytes, createHash } from "crypto";
import { env, jwtIssuer } from "../utils/env";

const legacySecret = new TextEncoder().encode(env.JWT_SECRET);
const JWT_ALG = "EdDSA";

let privateKeyCache: { pem: string; promise: Promise<CryptoKey> } | undefined;
let publicKeyCache: { pem: string; promise: Promise<CryptoKey> } | undefined;
let previousPublicKeyCache:
  | { pem: string; promise: Promise<CryptoKey> }
  | undefined;
let publicJwkCache:
  | { pem: string; kid: string; promise: Promise<JWK> }
  | undefined;
let previousPublicJwkCache:
  | { pem: string; kid: string; promise: Promise<JWK> }
  | undefined;

function normalizePem(value: string): string {
  return value.replace(/\\n/g, "\n").trim();
}

function hasAsymmetricJwtKeys(): boolean {
  return Boolean(env.JWT_PRIVATE_KEY && env.JWT_PUBLIC_KEY);
}

function hasPreviousPublicKey(): boolean {
  return Boolean(env.JWT_PREVIOUS_PUBLIC_KEY && env.JWT_PREVIOUS_KEY_ID);
}

function getPrivateKey(): Promise<CryptoKey> {
  if (!env.JWT_PRIVATE_KEY) {
    throw new Error("JWT_PRIVATE_KEY is required for asymmetric JWT signing");
  }

  if (privateKeyCache?.pem !== env.JWT_PRIVATE_KEY) {
    privateKeyCache = {
      pem: env.JWT_PRIVATE_KEY,
      promise: importPKCS8(normalizePem(env.JWT_PRIVATE_KEY), JWT_ALG),
    };
  }
  return privateKeyCache.promise;
}

function getPublicKey(): Promise<CryptoKey> {
  if (!env.JWT_PUBLIC_KEY) {
    throw new Error("JWT_PUBLIC_KEY is required for asymmetric JWT verification");
  }

  if (publicKeyCache?.pem !== env.JWT_PUBLIC_KEY) {
    publicKeyCache = {
      pem: env.JWT_PUBLIC_KEY,
      promise: importSPKI(normalizePem(env.JWT_PUBLIC_KEY), JWT_ALG),
    };
  }
  return publicKeyCache.promise;
}

function getPreviousPublicKey(): Promise<CryptoKey> {
  if (!env.JWT_PREVIOUS_PUBLIC_KEY) {
    throw new Error("JWT_PREVIOUS_PUBLIC_KEY is not configured");
  }

  if (previousPublicKeyCache?.pem !== env.JWT_PREVIOUS_PUBLIC_KEY) {
    previousPublicKeyCache = {
      pem: env.JWT_PREVIOUS_PUBLIC_KEY,
      promise: importSPKI(normalizePem(env.JWT_PREVIOUS_PUBLIC_KEY), JWT_ALG),
    };
  }
  return previousPublicKeyCache.promise;
}

export interface TokenClaims {
  sub: string; // user ID
  cid: string; // internal client UUID
  aud: string; // external application client ID
  email: string;
  permissions: string[]; // ["users:read", "billing:write"]
}

export type TokenPayload = Omit<JWTPayload, keyof TokenClaims> & TokenClaims;

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  expiresIn: number; // seconds
}

/**
 * Return the current public JWK used by consuming apps for local JWT verification.
 */
export async function getPublicJwk(): Promise<JWK> {
  if (!hasAsymmetricJwtKeys()) {
    throw new Error("JWKS is unavailable until JWT_PRIVATE_KEY and JWT_PUBLIC_KEY are configured");
  }

  if (
    publicJwkCache?.pem !== env.JWT_PUBLIC_KEY ||
    publicJwkCache?.kid !== env.JWT_KEY_ID
  ) {
    publicJwkCache = {
      pem: env.JWT_PUBLIC_KEY!,
      kid: env.JWT_KEY_ID,
      promise: getPublicKey().then(async (key) => {
        const jwk = await exportJWK(key);
        return {
          ...jwk,
          kid: env.JWT_KEY_ID,
          alg: JWT_ALG,
          use: "sig",
        };
      }),
    };
  }

  return publicJwkCache.promise;
}

/**
 * Return all active public JWKs (current key plus optional previous key during
 * rotation overlap) for publication at /.well-known/jwks.json.
 */
export async function getPublicJwks(): Promise<JWK[]> {
  const current = await getPublicJwk();
  if (!hasPreviousPublicKey()) return [current];

  if (
    !previousPublicJwkCache ||
    previousPublicJwkCache.pem !== env.JWT_PREVIOUS_PUBLIC_KEY ||
    previousPublicJwkCache.kid !== env.JWT_PREVIOUS_KEY_ID
  ) {
    previousPublicJwkCache = {
      pem: env.JWT_PREVIOUS_PUBLIC_KEY!,
      kid: env.JWT_PREVIOUS_KEY_ID!,
      promise: getPreviousPublicKey().then(async (key) => {
        const jwk = await exportJWK(key);
        return {
          ...jwk,
          kid: env.JWT_PREVIOUS_KEY_ID!,
          alg: JWT_ALG,
          use: "sig",
        };
      }),
    };
  }

  return [current, await previousPublicJwkCache.promise];
}

/**
 * Sign a short-lived access token (JWT)
 * Contains user ID, client ID, email, and flattened permissions
 */
export async function signAccessToken(
  payload: TokenClaims
): Promise<string> {
  if (hasAsymmetricJwtKeys()) {
    const privateKey = await getPrivateKey();
    return new SignJWT({ ...payload })
      .setProtectedHeader({ alg: JWT_ALG, kid: env.JWT_KEY_ID })
      .setIssuedAt()
      .setIssuer(jwtIssuer)
      .setAudience(payload.aud)
      .setExpirationTime(env.JWT_ACCESS_EXPIRY)
      .sign(privateKey);
  }

  return new SignJWT({ ...payload })
    .setProtectedHeader({ alg: "HS256", kid: "legacy-hs256" })
    .setIssuedAt()
    .setIssuer(jwtIssuer)
    .setAudience(payload.aud)
    .setExpirationTime(env.JWT_ACCESS_EXPIRY)
    .sign(legacySecret);
}

/**
 * Verify and decode an access token
 */
export async function verifyAccessToken(
  token: string,
  audience?: string
): Promise<TokenPayload> {
  const issuer = jwtIssuer;
  const { alg, kid } = decodeProtectedHeader(token);

  // Pin the algorithm to the key type so a token can never pick
  // which key it gets verified against
  if (alg === "HS256") {
    // HS256 is accepted only in the keyless development mode (which
    // signs HS256 and must verify it) or when explicitly re-enabled
    // for a legacy migration. Otherwise it is refused before touching
    // the secret, closing the legacy path by default.
    if (hasAsymmetricJwtKeys() && !env.ALLOW_LEGACY_HS256) {
      throw new Error(
        "HS256 tokens are not accepted, set ALLOW_LEGACY_HS256 to enable legacy verification"
      );
    }
    const { payload } = await jwtVerify(token, legacySecret, {
      issuer,
      audience,
      algorithms: ["HS256"],
    });
    return payload as TokenPayload;
  }

  if (!hasAsymmetricJwtKeys()) {
    throw new Error(`Unsupported token algorithm: ${alg}`);
  }

  const key =
    hasPreviousPublicKey() && kid === env.JWT_PREVIOUS_KEY_ID
      ? await getPreviousPublicKey()
      : await getPublicKey();

  const { payload } = await jwtVerify(token, key, {
    issuer,
    audience,
    algorithms: [JWT_ALG],
  });
  return payload as TokenPayload;
}

/**
 * Generate a cryptographically secure refresh token (opaque, not JWT)
 * Returns both the raw token (sent to client) and its hash (stored in DB)
 */
export function generateRefreshToken(): {
  token: string;
  hash: string;
} {
  const token = randomBytes(48).toString("base64url");
  const hash = hashToken(token);
  return { token, hash };
}

/**
 * SHA-256 hash a token for storage — we never store raw tokens
 */
export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

/**
 * Build a full token pair (access + refresh)
 */
export async function createTokenPair(
  payload: TokenClaims
): Promise<TokenPair & { refreshTokenHash: string }> {
  const [accessToken, { token: refreshToken, hash: refreshTokenHash }] =
    await Promise.all([
      signAccessToken(payload),
      Promise.resolve(generateRefreshToken()),
    ]);

  // Parse expiry string to seconds for the response
  const expiresIn = parseExpiry(env.JWT_ACCESS_EXPIRY);

  return { accessToken, refreshToken, expiresIn, refreshTokenHash };
}

function parseExpiry(expiry: string): number {
  const match = expiry.match(/^(\d+)([smhd])$/);
  if (!match) return 900; // default 15 min
  const [, num, unit] = match;
  const multipliers: Record<string, number> = {
    s: 1,
    m: 60,
    h: 3600,
    d: 86400,
  };
  return parseInt(num) * (multipliers[unit] || 60);
}
