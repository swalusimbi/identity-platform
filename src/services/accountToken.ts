import { randomBytes } from "crypto";
import { db } from "../db";
import { accountTokens } from "../db/schema";
import { and, eq, isNull, gt } from "drizzle-orm";
import { hashToken } from "./token";

export type AccountTokenPurpose = "password_reset" | "email_verify";

const TTL_HOURS: Record<AccountTokenPurpose, number> = {
  password_reset: 1,
  email_verify: 24,
};

/**
 * Invalidate all unused tokens of a given purpose for a user.
 * Used when issuing a replacement reset token or after completing a
 * password reset or password change so earlier reset and invite links
 * stop working immediately.
 */
export async function invalidateAccountTokens(
  userId: string,
  purpose: AccountTokenPurpose
): Promise<void> {
  await db
    .update(accountTokens)
    .set({ usedAt: new Date() })
    .where(
      and(
        eq(accountTokens.userId, userId),
        eq(accountTokens.purpose, purpose),
        isNull(accountTokens.usedAt)
      )
    );
}

/**
 * Issue a single-use token for the given purpose. The raw token goes
 * into the email link, only its hash is stored. ttlHours can stretch
 * the default lifetime, used by invites which carry reset tokens.
 *
 * Issuing a new password_reset token atomically invalidates any prior
 * unused password_reset (or invite) tokens for the same user.
 */
export async function createAccountToken(
  userId: string,
  purpose: AccountTokenPurpose,
  ttlHours: number = TTL_HOURS[purpose]
): Promise<string> {
  const token = randomBytes(32).toString("base64url");
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlHours * 60 * 60 * 1000);

  if (purpose === "password_reset") {
    await db.transaction(async (tx) => {
      await tx
        .update(accountTokens)
        .set({ usedAt: now })
        .where(
          and(
            eq(accountTokens.userId, userId),
            eq(accountTokens.purpose, "password_reset"),
            isNull(accountTokens.usedAt)
          )
        );

      await tx.insert(accountTokens).values({
        userId,
        purpose,
        tokenHash: hashToken(token),
        expiresAt,
      });
    });
  } else {
    await db.insert(accountTokens).values({
      userId,
      purpose,
      tokenHash: hashToken(token),
      expiresAt,
    });
  }

  return token;
}

/**
 * Atomically consume a token: marks it used and returns the owning
 * user id, or null when unknown, expired, used or the wrong purpose.
 */
export async function consumeAccountToken(
  token: string,
  purpose: AccountTokenPurpose
): Promise<{ userId: string } | null> {
  const now = new Date();

  const [consumed] = await db
    .update(accountTokens)
    .set({ usedAt: now })
    .where(
      and(
        eq(accountTokens.tokenHash, hashToken(token)),
        eq(accountTokens.purpose, purpose),
        isNull(accountTokens.usedAt),
        gt(accountTokens.expiresAt, now)
      )
    )
    .returning({ userId: accountTokens.userId });

  return consumed ?? null;
}

/**
 * Resolve a live, unused token without consuming it. Callers use this to
 * validate ownership before the final atomic consume.
 */
export async function resolveAccountToken(
  token: string,
  purpose: AccountTokenPurpose
): Promise<{ userId: string } | null> {
  const now = new Date();

  const [resolved] = await db
    .select({ userId: accountTokens.userId })
    .from(accountTokens)
    .where(
      and(
        eq(accountTokens.tokenHash, hashToken(token)),
        eq(accountTokens.purpose, purpose),
        isNull(accountTokens.usedAt),
        gt(accountTokens.expiresAt, now)
      )
    )
    .limit(1);

  return resolved ?? null;
}
