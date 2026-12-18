import { Router, Request, Response } from "express";
import { z } from "zod";
import { db } from "../db";
import {
  roles,
  permissions,
  rolePermissions,
  userRoles,
  users,
} from "../db/schema";
import { eq, and, inArray } from "drizzle-orm";
import { authenticate, authenticatedClientId } from "../middleware/authenticate";
import { apiLimiter } from "../middleware/rateLimit";
import { requirePermission } from "../middleware/authorize";
import { audit, auditActor, auditBatch } from "../services/audit";
import { AppError } from "../utils/errors";

const router = Router();

// All role management requires authentication
router.use(authenticate, apiLimiter);

// ─── Schemas ──────────────────────────────────────────────────────

const createRoleSchema = z.object({
  name: z.string().min(1).max(100),
  description: z.string().optional(),
  isDefault: z.boolean().optional(),
  permissionIds: z.array(z.string().uuid()).optional(),
});

const createPermissionSchema = z.object({
  resource: z.string().min(1).max(100),
  action: z.string().min(1).max(50),
  description: z.string().optional(),
});

const assignRoleSchema = z.object({
  userId: z.string().uuid(),
  roleId: z.string().uuid(),
});

// ─── Helpers ──────────────────────────────────────────────────────

/**
 * Ensure every permission id exists and belongs to the given client,
 * so a role can never carry another tenant's permissions.
 */
async function assertPermissionsBelongToClient(
  permissionIds: string[],
  clientId: string
): Promise<void> {
  if (permissionIds.length === 0) return;

  const owned = await db
    .select({ id: permissions.id })
    .from(permissions)
    .where(
      and(
        inArray(permissions.id, permissionIds),
        eq(permissions.clientId, clientId)
      )
    );

  if (owned.length !== new Set(permissionIds).size) {
    throw AppError.badRequest(
      "One or more permissions do not exist for this client",
      "UNKNOWN_PERMISSION"
    );
  }
}

async function assertUserBelongsToClient(
  userId: string,
  clientId: string
): Promise<void> {
  const [user] = await db
    .select({ id: users.id })
    .from(users)
    .where(and(eq(users.id, userId), eq(users.clientId, clientId)))
    .limit(1);

  if (!user) throw AppError.notFound("User not found", "USER_NOT_FOUND");
}

// ─── Permissions CRUD ─────────────────────────────────────────────

// GET /roles/permissions — list the client's permissions
router.get(
  "/permissions",
  requirePermission("roles:read"),
  async (req: Request, res: Response) => {
    const clientId = authenticatedClientId(req);
    const all = await db
      .select()
      .from(permissions)
      .where(eq(permissions.clientId, clientId));
    res.json(all);
  }
);

// POST /roles/permissions — create a new permission for the client
router.post(
  "/permissions",
  requirePermission("roles:write"),
  async (req: Request, res: Response) => {
    const body = createPermissionSchema.parse(req.body);
    const clientId = authenticatedClientId(req);

    const [perm] = await db
      .insert(permissions)
      .values({ ...body, clientId })
      .onConflictDoNothing()
      .returning();

    if (!perm) throw AppError.conflict("Permission already exists", "PERMISSION_EXISTS");

    await audit(req, {
      clientId,
      action: "permission.created",
      ...auditActor(req),
      targetType: "permission",
      targetId: perm.id,
      details: { resource: perm.resource, action: perm.action },
    });

    res.status(201).json(perm);
  }
);

// POST /roles/permissions/bulk — seed multiple permissions at once
router.post(
  "/permissions/bulk",
  requirePermission("roles:write"),
  async (req: Request, res: Response) => {
    const schema = z.array(createPermissionSchema).min(1).max(100);
    const body = schema.parse(req.body);
    const clientId = authenticatedClientId(req);

    const created = await db
      .insert(permissions)
      .values(body.map((perm) => ({ ...perm, clientId })))
      .onConflictDoNothing()
      .returning();

    const actor = auditActor(req);
    await auditBatch(
      req,
      created.map((perm) => ({
        clientId,
        action: "permission.created",
        ...actor,
        targetType: "permission",
        targetId: perm.id,
        details: { resource: perm.resource, action: perm.action },
      }))
    );

    res.status(201).json({ created: created.length, permissions: created });
  }
);

// ─── Roles CRUD ───────────────────────────────────────────────────

// GET /roles — list roles for the authenticated user's client
router.get(
  "/",
  requirePermission("roles:read"),
  async (req: Request, res: Response) => {
    const clientId = authenticatedClientId(req);

    const rows = await db
      .select({
        role: roles,
        permission: {
          id: permissions.id,
          resource: permissions.resource,
          action: permissions.action,
        },
      })
      .from(roles)
      .leftJoin(rolePermissions, eq(rolePermissions.roleId, roles.id))
      .leftJoin(permissions, eq(permissions.id, rolePermissions.permissionId))
      .where(eq(roles.clientId, clientId));

    const byRole = new Map<
      string,
      typeof rows[number]["role"] & {
        permissions: { id: string; resource: string; action: string }[];
      }
    >();
    for (const row of rows) {
      let entry = byRole.get(row.role.id);
      if (!entry) {
        entry = { ...row.role, permissions: [] };
        byRole.set(row.role.id, entry);
      }
      if (row.permission?.id) {
        entry.permissions.push(row.permission);
      }
    }

    res.json([...byRole.values()]);
  }
);

// POST /roles — create a role for the current client
router.post(
  "/",
  requirePermission("roles:write"),
  async (req: Request, res: Response) => {
    const body = createRoleSchema.parse(req.body);
    const clientId = authenticatedClientId(req);
    const permissionIds = [...new Set(body.permissionIds ?? [])];

    await assertPermissionsBelongToClient(permissionIds, clientId);

    const role = await db.transaction(async (tx) => {
      const [created] = await tx
        .insert(roles)
        .values({
          clientId,
          name: body.name,
          description: body.description,
          isDefault: body.isDefault ?? false,
        })
        .onConflictDoNothing()
        .returning();

      if (!created) {
        throw AppError.conflict("Role already exists", "ROLE_EXISTS");
      }

      if (permissionIds.length > 0) {
        await tx.insert(rolePermissions).values(
          permissionIds.map((pid) => ({
            roleId: created.id,
            permissionId: pid,
          }))
        );
      }

      return created;
    });

    await audit(req, {
      clientId,
      action: "role.created",
      ...auditActor(req),
      targetType: "role",
      targetId: role.id,
      details: { name: role.name },
    });

    res.status(201).json(role);
  }
);

// PUT /roles/:id/permissions — replace all permissions on a role
router.put(
  "/:id/permissions",
  requirePermission("roles:write"),
  async (req: Request, res: Response) => {
    const roleId = z.string().uuid().parse(req.params.id);
    const clientId = authenticatedClientId(req);

    const { permissionIds: rawPermissionIds } = z
      .object({ permissionIds: z.array(z.string().uuid()) })
      .parse(req.body);
    const permissionIds = [...new Set(rawPermissionIds)];

    // Verify role belongs to this client
    const [role] = await db
      .select()
      .from(roles)
      .where(and(eq(roles.id, roleId), eq(roles.clientId, clientId)))
      .limit(1);

    if (!role) throw AppError.notFound("Role not found", "ROLE_NOT_FOUND");

    await assertPermissionsBelongToClient(permissionIds, clientId);

    // Replace atomically so a failed insert can never leave the role empty
    await db.transaction(async (tx) => {
      await tx.delete(rolePermissions).where(eq(rolePermissions.roleId, roleId));

      if (permissionIds.length > 0) {
        await tx.insert(rolePermissions).values(
          permissionIds.map((pid) => ({ roleId, permissionId: pid }))
        );
      }
    });

    await audit(req, {
      clientId,
      action: "role.permissions_replaced",
      ...auditActor(req),
      targetType: "role",
      targetId: roleId,
      details: { permissionIds },
    });

    res.json({ message: "Permissions updated", roleId, permissionIds });
  }
);

// DELETE /roles/:id
router.delete(
  "/:id",
  requirePermission("roles:write"),
  async (req: Request, res: Response) => {
    const roleId = z.string().uuid().parse(req.params.id);
    const clientId = authenticatedClientId(req);

    const deleted = await db
      .delete(roles)
      .where(and(eq(roles.id, roleId), eq(roles.clientId, clientId)))
      .returning({ id: roles.id, name: roles.name });

    if (deleted.length === 0) throw AppError.notFound("Role not found", "ROLE_NOT_FOUND");

    await audit(req, {
      clientId,
      action: "role.deleted",
      ...auditActor(req),
      targetType: "role",
      targetId: roleId,
      details: { name: deleted[0].name },
    });

    res.json({ message: "Role deleted" });
  }
);

// ─── User role assignment ─────────────────────────────────────────

// POST /roles/assign — assign a role to a user
router.post(
  "/assign",
  requirePermission("roles:write"),
  async (req: Request, res: Response) => {
    const { userId, roleId } = assignRoleSchema.parse(req.body);
    const clientId = authenticatedClientId(req);

    // Verify role belongs to this client
    const [role] = await db
      .select()
      .from(roles)
      .where(and(eq(roles.id, roleId), eq(roles.clientId, clientId)))
      .limit(1);

    if (!role) throw AppError.notFound("Role not found", "ROLE_NOT_FOUND");
    await assertUserBelongsToClient(userId, clientId);

    await db
      .insert(userRoles)
      .values({ userId, roleId, clientId })
      .onConflictDoNothing();

    await audit(req, {
      clientId,
      action: "role.assigned",
      ...auditActor(req),
      targetType: "user",
      targetId: userId,
      details: { roleId, roleName: role.name },
    });

    res.json({ message: "Role assigned", userId, roleId });
  }
);

// POST /roles/revoke — remove a role from a user
router.post(
  "/revoke",
  requirePermission("roles:write"),
  async (req: Request, res: Response) => {
    const { userId, roleId } = assignRoleSchema.parse(req.body);
    const clientId = authenticatedClientId(req);

    const [role] = await db
      .select()
      .from(roles)
      .where(and(eq(roles.id, roleId), eq(roles.clientId, clientId)))
      .limit(1);

    if (!role) throw AppError.notFound("Role not found", "ROLE_NOT_FOUND");
    await assertUserBelongsToClient(userId, clientId);

    const deleted = await db
      .delete(userRoles)
      .where(
        and(
          eq(userRoles.userId, userId),
          eq(userRoles.roleId, roleId),
          eq(userRoles.clientId, clientId)
        )
      )
      .returning({ roleId: userRoles.roleId });

    if (deleted.length > 0) {
      await audit(req, {
        clientId,
        action: "role.revoked",
        ...auditActor(req),
        targetType: "user",
        targetId: userId,
        details: { roleId, roleName: role.name },
      });
    }

    res.json({ message: "Role revoked", userId, roleId });
  }
);

export default router;
