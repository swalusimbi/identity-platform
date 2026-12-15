# Contract: Authorization

Answering what an authenticated principal may do. The vocabulary is permission strings, the structure behind them is roles for users and service accounts, plus scopes for plain API keys.

## The vocabulary

A permission is `resource:action`, for example `users:read` or `billing:write`. Three forms satisfy a check for `users:delete`:

| Granted | Why it matches |
|---|---|
| `users:delete` | Exact |
| `users:*` | Resource wildcard |
| `*` | Superkey, matches everything |

The same strings and the same matching rules apply to user permissions, service account permissions and API key scopes. A route protected by `users:write` does not care which kind of principal presents it (`src/middleware/authorize.ts`).

## Who invokes and what they prove

Permission checks happen in two places with identical semantics:

- **Inside consumers**, against the `permissions` claim of a locally verified access token. No platform involvement
- **At the platform**, on the management APIs (`/users`, `/roles`, `/api-keys`, `/service-accounts`) and optionally through `POST /auth/verify` with a `requiredPermission`, where the response distinguishes `valid` (genuine artifact) from `authorized` (also holds the permission)

Managing the authorization data itself requires, per capability: `roles:read` or `roles:write` for the role and permission catalog (and `roles:write` whenever assigning or revoking roles on users or service accounts), `users:write` for provisioning and deactivation, `api-keys:read` or `api-keys:write` for plain keys and `service-accounts:read` or `service-accounts:write` for service accounts.

## What is guaranteed

- **Everything is per client.** Roles, the permission catalog and assignments live inside one client's silo. Role names are unique per client, permission `resource:action` pairs are unique per client and the platform refuses to attach another client's permissions or roles (`UNKNOWN_PERMISSION`, `UNKNOWN_ROLE`, checked against ownership on every mutation)
- **User permissions reach consumers only through tokens.** The user's roles are flattened into the `permissions` claim at login and refresh. There is no side channel that could disagree with the token
- **Service account permissions are live.** A service account key carries no scopes. Its account's roles are resolved on every API key authentication and every `/auth/verify` call
- **Default roles are automatic.** Roles marked `isDefault` are assigned at registration and at first OAuth sign in, so a fresh user's first token already carries the intended baseline
- **The management bootstrap is fixed.** Tenant bootstrap creates exactly eight permissions (`users`, `roles`, `api-keys` and `service-accounts`, each `read` and `write`) and binds them to the admin role it creates. A tenant's first admin can manage users, roles, keys and service accounts and nothing else until someone grants more
- **Privilege boundaries prevent lateral escalation.** `roles:write` is the tenant RBAC superadmin grant: holders can create roles and permissions and attach any tenant role to users or service accounts, while `users:write` and `service-accounts:write` alone cannot assign roles (`POST /users` with `roleIds`, `POST /service-accounts` with `roleIds`, `POST /service-accounts/:id/roles` and `DELETE /service-accounts/:id/roles/:roleId` also require `roles:write`). Plain API keys created through `POST /api-keys` are scope-attenuated: every requested scope (including wildcards such as `resource:*` or `*`) must be covered by the caller's own permissions or scopes

## What consumers may assume

- **Staleness is bounded by the access token lifetime.** A role granted or revoked takes effect on the user's next refresh, at most 15 minutes (default) after the change. This is the same revocation window defined in [sessions-and-tokens.md](sessions-and-tokens.md), authorization inherits it rather than adding its own
- Plain API key scope changes do not exist, keys are immutable except for revocation. To change a simple machine credential's access, issue a new key and revoke the old one. Revocation is immediate because keys are checked per request
- Service account role changes take effect on the next request made with any attached key. Deactivation of the service account makes all attached keys unusable immediately
- `requireAnyPermission` style OR checks exist on the platform side. Consumers implementing their own checks against the claim should replicate the three matching forms above and nothing subtler, there is no hierarchy, no implication and no deny rule

## The boundary with domain authorization

The platform owns identity and each application's management permissions. It deliberately does not own domain authorization: org memberships, project access, "which hospital does this doctor belong to". Consuming applications model those themselves, using `sub` as the join key. The litmus test: if another engineering team would not expect an identity platform to know it, the platform does not want it.

## When this can change

The string vocabulary, the three matching forms and the per client isolation are stable API, the `permissions` claim shape is load bearing for every consumer. Service accounts carry the same vocabulary without changing user tokens. If a richer model ever supersedes flat strings it will be additive, tokens will not stop carrying `permissions`.
