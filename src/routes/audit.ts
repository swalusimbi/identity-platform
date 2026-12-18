import { Router, Request, Response } from "express";
import { z } from "zod";
import { db } from "../db";
import { auditLogs } from "../db/schema";
import { eq, and, or, lt, gte, lte, desc, SQL } from "drizzle-orm";
import { authenticate, authenticatedClientId } from "../middleware/authenticate";
import { apiLimiter } from "../middleware/rateLimit";
import { requirePermission } from "../middleware/authorize";
import { AppError } from "../utils/errors";

const router = Router();

router.use(authenticate, apiLimiter);

const cursorPayloadSchema = z.object({
  c: z.string().datetime(),
  i: z.string().uuid(),
});

function encodeAuditCursor(createdAt: Date, id: string): string {
  return Buffer.from(
    JSON.stringify({ c: createdAt.toISOString(), i: id }),
    "utf8"
  ).toString("base64url");
}

function decodeAuditCursor(raw: string): { createdAt: Date; id: string } {
  try {
    const parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
    const data = cursorPayloadSchema.parse(parsed);
    return { createdAt: new Date(data.c), id: data.i };
  } catch {
    throw AppError.badRequest("Invalid pagination cursor", "INVALID_CURSOR");
  }
}

const listSchema = z.object({
  action: z.string().max(64).optional(),
  actorId: z.string().uuid().optional(),
  targetId: z.string().uuid().optional(),
  from: z.coerce.date().optional(),
  to: z.coerce.date().optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  // Composite keyset cursor (preferred: deterministic across ties)
  cursor: z.string().min(1).max(512).optional(),
  // Legacy timestamp cursor: return rows strictly older than this timestamp
  before: z.coerce.date().optional(),
});

// ─── GET /audit — the client's history, newest first ──────────────
// Reads require a dedicated audit:read grant, deliberately not
// bundled into users:read (docs/contracts/audit.md)

router.get(
  "/",
  requirePermission("audit:read"),
  async (req: Request, res: Response) => {
    const query = listSchema.parse(req.query);
    const clientId = authenticatedClientId(req);

    const conditions: SQL[] = [eq(auditLogs.clientId, clientId)];
    if (query.action) conditions.push(eq(auditLogs.action, query.action));
    if (query.actorId) conditions.push(eq(auditLogs.actorId, query.actorId));
    if (query.targetId) conditions.push(eq(auditLogs.targetId, query.targetId));
    if (query.from) conditions.push(gte(auditLogs.createdAt, query.from));
    if (query.to) conditions.push(lte(auditLogs.createdAt, query.to));

    if (query.cursor) {
      const { createdAt, id } = decodeAuditCursor(query.cursor);
      conditions.push(
        or(
          lt(auditLogs.createdAt, createdAt),
          and(eq(auditLogs.createdAt, createdAt), lt(auditLogs.id, id))
        )!
      );
    } else if (query.before) {
      conditions.push(lt(auditLogs.createdAt, query.before));
    }

    // Fetch one extra row to know accurately whether another page exists
    const rows = await db
      .select()
      .from(auditLogs)
      .where(and(...conditions))
      .orderBy(desc(auditLogs.createdAt), desc(auditLogs.id))
      .limit(query.limit + 1);

    const hasMore = rows.length > query.limit;
    const entries = hasMore ? rows.slice(0, query.limit) : rows;
    const last = entries[entries.length - 1];

    res.json({
      entries,
      // Legacy timestamp cursor kept for existing callers
      nextBefore: hasMore ? last.createdAt.toISOString() : null,
      // Pass as ?cursor= to fetch the next page without skipping same-millisecond ties
      nextCursor: hasMore ? encodeAuditCursor(last.createdAt, last.id) : null,
    });
  }
);

export default router;
