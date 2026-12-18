import crypto from "crypto";
import { describe, it, expect } from "vitest";
import request from "supertest";
import { createLocalJWKSet, importPKCS8, jwtVerify, SignJWT } from "jose";
import app from "../src/app";
import { env } from "../src/utils/env";
import { verifyAccessToken } from "../src/services/token";
import { createTestClient, registerTestUser } from "./helpers";

describe("JWKS", () => {
  it("publishes the EdDSA public key", async () => {
    const res = await request(app).get("/.well-known/jwks.json");

    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toContain("max-age=300");
    expect(res.body.keys).toHaveLength(1);
    expect(res.body.keys[0]).toMatchObject({
      kty: "OKP",
      crv: "Ed25519",
      alg: "EdDSA",
      use: "sig",
      kid: process.env.JWT_KEY_ID,
    });
    // Never leak private key material
    expect(res.body.keys[0].d).toBeUndefined();
  });

  it("lets consumers verify access tokens locally, like the SDK does", async () => {
    const client = await createTestClient("jwks-app");
    const user = await registerTestUser(client, "jwks@example.com");

    const jwksRes = await request(app).get("/.well-known/jwks.json");
    const jwks = createLocalJWKSet(jwksRes.body);

    // Issuer defaults to the SERVICE_URL hostname
    const issuer = new URL(process.env.SERVICE_URL!).hostname;
    const { payload, protectedHeader } = await jwtVerify(
      user.accessToken,
      jwks,
      { issuer, audience: client.clientId }
    );

    expect(protectedHeader.alg).toBe("EdDSA");
    expect(payload.sub).toBe(user.id);
    expect(payload.cid).toBe(client.id);
    expect(payload.aud).toBe(client.clientId);
    expect(payload.email).toBe("jwks@example.com");
    expect(Array.isArray(payload.permissions)).toBe(true);
  });

  it("publishes and verifies both current and previous keys during key rotation", async () => {
    const previousPair = crypto.generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const previousKid = "identity-platform-v0-retiring";
    const mutableEnv = env as {
      JWT_PREVIOUS_PUBLIC_KEY?: string;
      JWT_PREVIOUS_KEY_ID?: string;
    };
    const origKey = mutableEnv.JWT_PREVIOUS_PUBLIC_KEY;
    const origKid = mutableEnv.JWT_PREVIOUS_KEY_ID;

    mutableEnv.JWT_PREVIOUS_PUBLIC_KEY = previousPair.publicKey;
    mutableEnv.JWT_PREVIOUS_KEY_ID = previousKid;

    try {
      const client = await createTestClient("jwks-rotation-app");
      const user = await registerTestUser(client, "jwks-rot@example.com");
      const issuer = new URL(process.env.SERVICE_URL!).hostname;

      const jwksRes = await request(app).get("/.well-known/jwks.json");
      expect(jwksRes.status).toBe(200);
      expect(jwksRes.body.keys).toHaveLength(2);
      expect(jwksRes.body.keys[0]).toMatchObject({
        kty: "OKP",
        crv: "Ed25519",
        alg: "EdDSA",
        use: "sig",
        kid: process.env.JWT_KEY_ID,
      });
      expect(jwksRes.body.keys[1]).toMatchObject({
        kty: "OKP",
        crv: "Ed25519",
        alg: "EdDSA",
        use: "sig",
        kid: previousKid,
      });
      expect(jwksRes.body.keys[1].d).toBeUndefined();

      // Token signed with the retiring key verifies both locally via JWKS and on the platform
      const prevPrivateKey = await importPKCS8(previousPair.privateKey, "EdDSA");
      const retiringToken = await new SignJWT({
        sub: user.id,
        cid: client.id,
        email: user.email,
        permissions: ["notes:read"],
      })
        .setProtectedHeader({ alg: "EdDSA", kid: previousKid })
        .setIssuer(issuer)
        .setAudience(client.clientId)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(prevPrivateKey);

      const jwks = createLocalJWKSet(jwksRes.body);
      const localCurrent = await jwtVerify(user.accessToken, jwks, {
        issuer,
        audience: client.clientId,
      });
      expect(localCurrent.payload.sub).toBe(user.id);

      const localPrevious = await jwtVerify(retiringToken, jwks, {
        issuer,
        audience: client.clientId,
      });
      expect(localPrevious.payload.sub).toBe(user.id);

      const platformCurrent = await verifyAccessToken(user.accessToken, client.clientId);
      expect(platformCurrent.sub).toBe(user.id);

      const platformPrevious = await verifyAccessToken(retiringToken, client.clientId);
      expect(platformPrevious.sub).toBe(user.id);
      expect(platformPrevious.permissions).toEqual(["notes:read"]);
    } finally {
      mutableEnv.JWT_PREVIOUS_PUBLIC_KEY = origKey;
      mutableEnv.JWT_PREVIOUS_KEY_ID = origKid;
    }
  });
});
