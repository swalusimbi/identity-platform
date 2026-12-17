import { Router, Request, Response } from "express";
import { z } from "zod";
import { db } from "../db";
import { users, clients, roles, userRoles, refreshTokens } from "../db/schema";
import { eq, and, inArray } from "drizzle-orm";
import { authenticate, authenticatedClientId } from "../middleware/authenticate";
import { apiLimiter } from "../middleware/rateLimit";
import { assertPermission, requirePermission } from "../middleware/authorize";
import { createAccountToken } from "../services/accountToken";
import { sendMail } from "../services/mailer";
import { audit, auditActor } from "../services/audit";
import { AppError, isUniqueViolation } from "../utils/errors";

const router = Router();

router.use(authenticate, apiLimiter);

// ─── Schemas ──────────────────────────────────────────────────────

const createUserSchema = z.object({
  email: z.string().email().max(320),
  roleIds: z.array(z.string().uuid()).optional(),
  // Invites email a set-password link (24h). Disable for accounts
  // that will only ever sign in through OAuth.
  sendInvite: z.boolean().default(true),
});

const updateUserSchema = z.object({
  isActive: z.boolean(),
});

// ─── POST /users — provision a user (invite flow) ─────────────────

router.post(
  "/",
  requirePermission("users:write"),
  async (req: Request, res: Response) => {
    const body = createUserSchema.parse(req.body);
    const clientId = authenticatedClientId(req);
    const email = body.email.toLowerCase();
    const roleIds = [...new Set(body.roleIds ?? [])];

    if (roleIds.length > 0) {
      assertPermission(req, "roles:write");
    }

    const [client] = await db
      .select()
      .from(clients)
      .where(eq(clients.id, clientId))
      .limit(1);
    if (!client) throw AppError.unauthorized("Client not found", "INVALID_CLIENT");

    if (body.sendInvite && !client.passwordResetUrl) {
      throw AppError.badRequest(
        "Set passwordResetUrl on the client first, invites link there",
        "RESET_URL_NOT_CONFIGURED"
      );
    }

    const [existing] = await db
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.clientId, clientId), eq(users.email, email)))
      .limit(1);
    if (existing) throw AppError.conflict("Email already registered", "EMAIL_EXISTS");

    // Roles must belong to this client
    if (roleIds.length > 0) {
      const owned = await db
        .select({ id: roles.id })
        .from(roles)
        .where(and(inArray(roles.id, roleIds), eq(roles.clientId, clientId)));
      if (owned.length !== new Set(roleIds).size) {
        throw AppError.badRequest(
          "One or more roles do not exist for this client",
          "UNKNOWN_ROLE"
        );
      }
    }

    // No password, the invite link sets it
    let user: { id: string; email: string };
    try {
      user = await db.transaction(async (tx) => {
        const [created] = await tx
          .insert(users)
          .values({ clientId, email })
          .returning({ id: users.id, email: users.email });

        if (roleIds.length > 0) {
          await tx
            .insert(userRoles)
            .values(roleIds.map((roleId) => ({ userId: created.id, roleId, clientId })));
        }

        return created;
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw AppError.conflict("Email already registered", "EMAIL_EXISTS");
      }
      throw err;
    }

    // Same tolerance as bootstrap: the user exists either way, a mail
    // outage downgrades the invite to a warning instead of a 5xx that
    // leaves the account created but the response an error
    let invited = false;
    let inviteFailed = false;
    if (body.sendInvite) {
      const token = await createAccountToken(user.id, "password_reset", 24);
      const link = new URL(client.passwordResetUrl!);
      link.searchParams.set("token", token);

      try {
        await sendMail({
          to: email,
          subject: `Your ${client.name} account`,
          text: [
            `An account has been created for you at ${client.name}.`,
            "",
            `Set your password here (valid for 24 hours): ${link.toString()}`,
          ].join("\n"),
        });
        invited = true;
      } catch {
        inviteFailed = true;
      }
    }

    await audit(req, {
      clientId,
      action: "user.provisioned",
      ...auditActor(req),
      targetType: "user",
      targetId: user.id,
      details: { email: user.email, invited },
    });

    res.status(201).json({
      id: user.id,
      email: user.email,
      roleIds,
      invited,
      ...(inviteFailed && {
        warning:
          "The invite email could not be delivered. Once mail is back, resend it through the password reset flow.",
      }),
    });
  }
);

// ─── GET /users — list the client's users ─────────────────────────

router.get(
  "/",
  requirePermission("users:read"),
  async (req: Request, res: Response) => {
    const clientId = authenticatedClientId(req);

    const all = await db
      .select({
        id: users.id,
        email: users.email,
        emailVerified: users.emailVerified,
        isActive: users.isActive,
        oauthProvider: users.oauthProvider,
        createdAt: users.createdAt,
      })
      .from(users)
      .where(eq(users.clientId, clientId))
      .orderBy(users.createdAt);

    res.json(all);
  }
);

// ─── PATCH /users/:id — deactivate or reactivate ──────────────────

router.patch(
  "/:id",
  requirePermission("users:write"),
  async (req: Request, res: Response) => {
    const userId = z.string().uuid().parse(req.params.id);
    const body = updateUserSchema.parse(req.body);
    const clientId = authenticatedClientId(req);

    if (!body.isActive && req.user?.sub === userId) {
      throw AppError.badRequest(
        "You cannot deactivate your own account",
        "SELF_DEACTIVATION_FORBIDDEN"
      );
    }

    const [updated] = await db
      .update(users)
      .set({ isActive: body.isActive, updatedAt: new Date() })
      .where(and(eq(users.id, userId), eq(users.clientId, clientId)))
      .returning({ id: users.id, email: users.email, isActive: users.isActive });

    if (!updated) throw AppError.notFound("User not found", "USER_NOT_FOUND");

    // Offboarding: kill every session now. Outstanding access tokens
    // still ride out their TTL, that window is the documented contract.
    if (!body.isActive) {
      await db
        .update(refreshTokens)
        .set({ revoked: true, revokedReason: "security" })
        .where(eq(refreshTokens.userId, userId));
    }

    await audit(req, {
      clientId,
      action: body.isActive ? "user.reactivated" : "user.deactivated",
      ...auditActor(req),
      targetType: "user",
      targetId: userId,
    });

    res.json(updated);
  }
);

export default router;
