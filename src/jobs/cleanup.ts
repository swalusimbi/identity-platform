import { sql } from "../db";
import { env } from "../utils/env";

// Rows are kept this long past expiry. Revoked but unexpired rows must
// stay, replay detection on /auth/refresh depends on finding them.
const RETENTION_DAYS = 30;
const RUN_INTERVAL_MS = 24 * 60 * 60 * 1000;
const INITIAL_RUN_DELAY_MS = 30_000;
const DEFAULT_BATCH_SIZE = 5_000;

async function deleteInBatches(
  deleteBatch: (limit: number) => Promise<number>,
  batchSize: number = DEFAULT_BATCH_SIZE
): Promise<number> {
  let total = 0;
  while (true) {
    const removed = await deleteBatch(batchSize);
    total += removed;
    if (removed < batchSize) break;
  }
  return total;
}

/**
 * Delete refresh tokens that expired more than RETENTION_DAYS ago in
 * bounded batches without materializing deleted IDs.
 * Returns the number of rows removed.
 */
export async function cleanupExpiredRefreshTokens(
  batchSize: number = DEFAULT_BATCH_SIZE
): Promise<number> {
  const cutoff = new Date(
    Date.now() - RETENTION_DAYS * 24 * 60 * 60 * 1000
  ).toISOString();

  return deleteInBatches(async (limit) => {
    const result = await sql`
      WITH doomed AS (
        SELECT id FROM refresh_tokens
        WHERE expires_at < ${cutoff}
        LIMIT ${limit}
      )
      DELETE FROM refresh_tokens
      USING doomed
      WHERE refresh_tokens.id = doomed.id
    `;
    return result.count;
  }, batchSize);
}

/**
 * Delete account tokens (password reset, email verification) that
 * expired more than RETENTION_DAYS ago in bounded batches.
 */
export async function cleanupExpiredAccountTokens(
  batchSize: number = DEFAULT_BATCH_SIZE
): Promise<number> {
  const cutoff = new Date(
    Date.now() - RETENTION_DAYS * 24 * 60 * 60 * 1000
  ).toISOString();

  return deleteInBatches(async (limit) => {
    const result = await sql`
      WITH doomed AS (
        SELECT id FROM account_tokens
        WHERE expires_at < ${cutoff}
        LIMIT ${limit}
      )
      DELETE FROM account_tokens
      USING doomed
      WHERE account_tokens.id = doomed.id
    `;
    return result.count;
  }, batchSize);
}

/**
 * Delete audit rows older than the retention window
 * (AUDIT_RETENTION_DAYS, default 365) in bounded batches. Inside the
 * window the table is append only, this is the single sanctioned delete path.
 */
export async function cleanupExpiredAuditLogs(
  batchSize: number = DEFAULT_BATCH_SIZE
): Promise<number> {
  const cutoff = new Date(
    Date.now() - env.AUDIT_RETENTION_DAYS * 24 * 60 * 60 * 1000
  ).toISOString();

  return deleteInBatches(async (limit) => {
    const result = await sql`
      WITH doomed AS (
        SELECT id FROM audit_logs
        WHERE created_at < ${cutoff}
        LIMIT ${limit}
      )
      DELETE FROM audit_logs
      USING doomed
      WHERE audit_logs.id = doomed.id
    `;
    return result.count;
  }, batchSize);
}

/**
 * Delay the initial cleanup slightly after boot so startup traffic stays
 * fast, then run once a day. Timers are unref'd and a stop handle is
 * returned for graceful shutdown.
 */
export function scheduleRefreshTokenCleanup(): () => void {
  const run = async () => {
    try {
      const refresh = await cleanupExpiredRefreshTokens();
      const account = await cleanupExpiredAccountTokens();
      const auditRows = await cleanupExpiredAuditLogs();
      const total = refresh + account + auditRows;
      if (total > 0) console.log(`✓ Removed ${total} stale rows`);
    } catch (err) {
      console.error("Token cleanup failed:", err);
    }
  };

  let interval: NodeJS.Timeout | undefined;
  const initialTimer = setTimeout(() => {
    void run();
    interval = setInterval(() => {
      void run();
    }, RUN_INTERVAL_MS);
    interval.unref();
  }, INITIAL_RUN_DELAY_MS);
  initialTimer.unref();

  return () => {
    clearTimeout(initialTimer);
    if (interval) clearInterval(interval);
  };
}
