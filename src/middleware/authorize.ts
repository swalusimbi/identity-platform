import { Request, Response, NextFunction } from "express";
import { hasScope } from "../services/apiKey";
import { AppError } from "../utils/errors";

/**
 * Assert that the authenticated principal (JWT user or API key) holds a
 * specific permission/scope. Throws AppError (401/403) otherwise.
 */
export function assertPermission(req: Request, permission: string): void {
  // JWT-authenticated user
  if (req.user) {
    const perms = req.user.permissions || [];
    if (hasScope(perms, permission)) {
      return;
    }

    throw AppError.forbidden(
      `Missing permission: ${permission}`,
      "INSUFFICIENT_PERMISSIONS"
    );
  }

  // API key-authenticated request
  if (req.apiKey) {
    if (hasScope(req.apiKey.scopes, permission)) {
      return;
    }
    throw AppError.forbidden(
      `API key missing scope: ${permission}`,
      "INSUFFICIENT_SCOPE"
    );
  }

  throw AppError.unauthorized("Authentication required", "UNAUTHENTICATED");
}

/**
 * Require a specific permission. Use after authenticate().
 *
 * Usage in routes:
 *   router.delete("/users/:id", authenticate, requirePermission("users:delete"), handler)
 *
 * Checks:
 *   - JWT users: checks permissions[] in the token payload
 *   - API key users: checks scopes[] on the key
 */
export function requirePermission(permission: string) {
  return (req: Request, _res: Response, next: NextFunction) => {
    assertPermission(req, permission);
    return next();
  };
}

/**
 * Require ANY of the listed permissions (OR logic)
 */
export function requireAnyPermission(...permissions: string[]) {
  return (req: Request, _res: Response, next: NextFunction) => {
    if (!req.user && !req.apiKey) {
      throw AppError.unauthorized("Authentication required", "UNAUTHENTICATED");
    }

    for (const perm of permissions) {
      try {
        assertPermission(req, perm);
        return next(); // First match wins
      } catch {
        continue;
      }
    }

    if (req.apiKey) {
      throw AppError.forbidden(
        `API key requires one of: ${permissions.join(", ")}`,
        "INSUFFICIENT_SCOPE"
      );
    }

    throw AppError.forbidden(
      `Requires one of: ${permissions.join(", ")}`,
      "INSUFFICIENT_PERMISSIONS"
    );
  };
}
