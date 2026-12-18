# Operations: Key Rotation

The platform holds four secrets an operator may need to rotate. Only one of them, the signing key, has consumer visible mechanics. This runbook covers all four, the routine procedure and the compromise procedure.

## The signing key (Ed25519)

JWKS supports publishing two public keys at once (`JWT_PUBLIC_KEY` / `JWT_KEY_ID` plus optional `JWT_PREVIOUS_PUBLIC_KEY` / `JWT_PREVIOUS_KEY_ID`), so routine rotation is zero-downtime with no forced logouts.

### Routine rotation (zero-downtime overlap)

1. Generate a new pair:

   ```bash
   openssl genpkey -algorithm Ed25519 -out jwt-private.pem
   openssl pkey -in jwt-private.pem -pubout -out jwt-public.pem
   ```

2. Move the old `JWT_PUBLIC_KEY` and `JWT_KEY_ID` into `JWT_PREVIOUS_PUBLIC_KEY` and `JWT_PREVIOUS_KEY_ID`
3. Set the new `JWT_PRIVATE_KEY`, `JWT_PUBLIC_KEY` and bumped `JWT_KEY_ID` (for example `identity-platform-v1` to `identity-platform-v2`). The `kid` bump is required so consumers fetch the new key on first sight
4. Restart the service. New access tokens are signed with the new key while `/.well-known/jwks.json` and platform verification accept both keys
5. After at least `JWT_ACCESS_EXPIRY` plus the JWKS cache window (20 minutes for the default 15 minute access token TTL), unset `JWT_PREVIOUS_PUBLIC_KEY` and `JWT_PREVIOUS_KEY_ID` and restart again

### What consumers experience

During the overlap window, in-flight tokens signed with the previous `kid` continue verifying both locally through JWKS and remotely on the platform without interruption. Once a consumer receives a token signed with the new `kid`, its JWKS client refetches `/.well-known/jwks.json` and caches both keys.

If you skip `JWT_PREVIOUS_*` and perform a single-key swap instead, tokens signed by the old key immediately fail verification as `TOKEN_INVALID` (not `TOKEN_EXPIRED`). Because compliant consumers only refresh on `TOKEN_EXPIRED` and log users out on `TOKEN_INVALID`, always use the dual-key overlap for routine rotations.

### Compromise rotation

If the private key may have been exposed, do NOT keep the compromised key in `JWT_PREVIOUS_PUBLIC_KEY`. Do both:

1. Perform an immediate single-key swap (unset any `JWT_PREVIOUS_*` variables, replace `JWT_PRIVATE_KEY`, `JWT_PUBLIC_KEY` and bump `JWT_KEY_ID`) and restart
2. Revoke every active session so all outstanding refresh tokens die:

   ```sql
   UPDATE refresh_tokens SET revoked = true WHERE revoked = false;
   ```

Every user logs in again. That is the point: after the revocation plus one access token lifetime, nothing the attacker holds works.

### Changing the kid without changing the key

Do not. A `kid` change alone has the consumer facing blast radius of a full rotation with none of the benefit: JWKS stops publishing the old id, consumers fail local verification of every in flight token as a definitive 401 (the SDK does not fall back for unknown key ids) and every session is forced through a refresh within one access token lifetime. The platform itself keeps verifying old tokens because it selects the key from configuration, not from the token header, so the disruption is entirely at the consumers.

The policy this implies: the `kid`, including its code default, only ever changes as part of an intentional signing key rotation. Deployments that pin `JWT_KEY_ID` in their environment are immune to default changes either way, which is one more reason to pin it.

## The admin key

`ADMIN_KEY` guards client registration and tenant management. Rotation is an environment change plus restart, nothing consumer visible depends on it. Rotate it like any shared secret: on operator turnover and on any suspicion. Choose a long random value, the comparison is constant time but entropy is your job.

## Client secrets

Rotated per client through the API, no restart involved:

```bash
curl -X POST https://auth.example.com/clients/<uuid>/rotate-secret \
  -H "X-Admin-Key: $ADMIN_KEY"
```

The old secret stops working in the same operation that mints the new one, so coordinate with the application's redeploy. The new secret is shown once in the response and stored only as a hash, exactly like at registration.

## JWT_SECRET (legacy and state encryption)

`JWT_SECRET` no longer signs new tokens once Ed25519 keys are configured, but it still derives the AES-256-GCM key that encrypts OAuth state. When `ALLOW_LEGACY_HS256=true`, it also verifies leftover legacy HS256 tokens. Rotating it therefore:

- Invalidates any in flight OAuth sign in, a 10 minute blast radius at most (state expires after 10 minutes anyway)
- Kills any legacy HS256 access tokens still circulating, at most one access token lifetime of disruption

Both effects are self healing, users retry the sign in or refresh. Safe to rotate whenever, just not mid incident while you are also debugging OAuth.
