import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from "vitest";
import request from "supertest";
import { createHash, randomBytes } from "crypto";
import { eq, and } from "drizzle-orm";
import app from "../src/app";
import { db } from "../src/db";
import { auditLogs, users } from "../src/db/schema";
import { env } from "../src/utils/env";
import {
  encryptState,
  decryptState,
  generateAuthCode,
  storeAuthCode,
  consumeAuthCode,
  verifierMatchesChallenge,
} from "../src/services/oauth";
import {
  createTestClient,
  refreshOperationId,
  registerTestUser,
  seedDefaultRole,
  uniqueIp,
  TestClient,
  TestUser,
} from "./helpers";

const ADMIN_KEY = process.env.ADMIN_KEY!;
const REDIRECT_URI = "https://app.example.com/auth/callback";

describe("OAuth state parameter", () => {
  it("round-trips through encrypt/decrypt", () => {
    const state = {
      clientId: "cl_abc",
      redirectUri: REDIRECT_URI,
      nonce: "nonce-1",
    };
    expect(decryptState(encryptState(state))).toMatchObject(state);
  });

  it("rejects expired state", () => {
    vi.useFakeTimers();
    try {
      const encrypted = encryptState({
        clientId: "cl_abc",
        redirectUri: REDIRECT_URI,
        nonce: "nonce-exp",
      });
      vi.advanceTimersByTime(11 * 60 * 1000);
      expect(() => decryptState(encrypted)).toThrow(/expired/i);
    } finally {
      vi.useRealTimers();
    }
  });

  it("rejects tampered state", () => {
    const encrypted = encryptState({
      clientId: "cl_abc",
      redirectUri: REDIRECT_URI,
      nonce: "nonce-2",
    });
    const [iv, tag, ciphertext] = encrypted.split(".");
    const flipped =
      ciphertext[0] === "A" ? `B${ciphertext.slice(1)}` : `A${ciphertext.slice(1)}`;
    expect(() => decryptState(`${iv}.${tag}.${flipped}`)).toThrow();
  });
});

describe("authorization codes", () => {
  it("can be consumed exactly once", async () => {
    const code = generateAuthCode();
    const data = {
      userId: "user-1",
      clientId: "internal-uuid",
      appClientId: "cl_abc",
      redirectUri: REDIRECT_URI,
    };

    await storeAuthCode(code, data);
    expect(await consumeAuthCode(code)).toEqual(data);
    expect(await consumeAuthCode(code)).toBeNull();
  });

  it("returns null for unknown codes", async () => {
    expect(await consumeAuthCode("never-stored")).toBeNull();
  });
});

describe("GET /auth/oauth/:provider (initiate)", () => {
  let client: TestClient;

  beforeAll(async () => {
    const res = await request(app)
      .post("/clients")
      .set("X-Admin-Key", ADMIN_KEY)
      .send({ name: "oauth-initiate-app", redirectUris: [REDIRECT_URI] });
    client = {
      id: res.body.id,
      clientId: res.body.clientId,
      clientSecret: res.body.clientSecret,
    };
  });

  it("redirects to the provider with an encrypted state", async () => {
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: client.clientId,
      redirect_uri: REDIRECT_URI,
    });

    expect(res.status).toBe(302);
    const url = new URL(res.headers.location);
    expect(url.hostname).toBe("accounts.google.com");
    expect(url.searchParams.get("redirect_uri")).toBe(
      `${process.env.SERVICE_URL}/auth/oauth/google/callback`
    );
    expect(url.searchParams.get("access_type")).toBeNull();
    expect(url.searchParams.get("prompt")).toBeNull();

    const state = decryptState(url.searchParams.get("state")!);
    expect(state.clientId).toBe(client.clientId);
    expect(state.redirectUri).toBe(REDIRECT_URI);
    expect(state.nonce).toBeTruthy();
  });

  it("rejects an unregistered redirect_uri", async () => {
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: client.clientId,
      redirect_uri: "https://evil.example.com/steal",
    });
    expect(res.status).toBe(400);
  });

  it("rejects clients that have no registered redirect URIs", async () => {
    const bare = await createTestClient("oauth-no-uris-app");
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: bare.clientId,
      redirect_uri: REDIRECT_URI,
    });
    expect(res.status).toBe(400);
  });

  it("rejects an unknown client_id", async () => {
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: "cl_does_not_exist",
      redirect_uri: REDIRECT_URI,
    });
    expect(res.status).toBe(400);
  });

  it("rejects an unsupported provider with a 400", async () => {
    const res = await request(app).get("/auth/oauth/myspace").query({
      client_id: client.clientId,
      redirect_uri: REDIRECT_URI,
    });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("UNSUPPORTED_PROVIDER");
  });

  it("rejects a challenge without a method (PKCE is a pair)", async () => {
    const challenge = createHash("sha256")
      .update(randomBytes(48).toString("base64url"))
      .digest("base64url");
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: client.clientId,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
    });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("VALIDATION_ERROR");
  });

  it("rejects a method without a challenge", async () => {
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: client.clientId,
      redirect_uri: REDIRECT_URI,
      code_challenge_method: "S256",
    });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("VALIDATION_ERROR");
  });

  it("accepts a complete PKCE pair on a confidential client", async () => {
    const challenge = createHash("sha256")
      .update(randomBytes(48).toString("base64url"))
      .digest("base64url");
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: client.clientId,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    expect(res.status).toBe(302);
  });

  it("accepts neither PKCE parameter on a confidential client", async () => {
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: client.clientId,
      redirect_uri: REDIRECT_URI,
    });
    expect(res.status).toBe(302);
  });
});

describe("POST /auth/oauth/token (code exchange)", () => {
  let client: TestClient;
  let user: TestUser;

  beforeAll(async () => {
    client = await createTestClient("oauth-token-app");
    user = await registerTestUser(client, "oauth-user@example.com");
  });

  async function storeCodeForUser(): Promise<string> {
    const code = generateAuthCode();
    await storeAuthCode(code, {
      userId: user.id,
      clientId: client.id,
      appClientId: client.clientId,
      redirectUri: REDIRECT_URI,
    });
    return code;
  }

  it("exchanges a valid code for a token pair", async () => {
    const code = await storeCodeForUser();

    const res = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri: REDIRECT_URI,
    });

    expect(res.status).toBe(200);
    expect(res.body.user.id).toBe(user.id);
    expect(res.body.accessToken).toBeTruthy();
    expect(res.body.refreshToken).toBeTruthy();
  });

  it("rejects code replay", async () => {
    const code = await storeCodeForUser();
    const body = {
      code,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri: REDIRECT_URI,
    };

    const first = await request(app).post("/auth/oauth/token").send(body);
    expect(first.status).toBe(200);

    const replay = await request(app).post("/auth/oauth/token").send(body);
    expect(replay.status).toBe(401);
    expect(replay.body.code).toBe("INVALID_CODE");
  });

  it("rejects a code issued to a different client", async () => {
    const code = await storeCodeForUser();
    const other = await createTestClient("oauth-other-app");

    const res = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: other.clientId,
      clientSecret: other.clientSecret,
      redirectUri: REDIRECT_URI,
    });
    expect(res.status).toBe(401);
    expect(res.body.code).toBe("CLIENT_MISMATCH");

    const rightful = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri: REDIRECT_URI,
    });
    expect(rightful.status).toBe(200);
  });

  it("rejects a wrong client secret", async () => {
    const code = await storeCodeForUser();

    const res = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: client.clientId,
      clientSecret: "cs_wrong",
      redirectUri: REDIRECT_URI,
    });
    expect(res.status).toBe(401);

    const rightful = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri: REDIRECT_URI,
    });
    expect(rightful.status).toBe(200);
  });

  it("rejects a redirect_uri mismatch", async () => {
    const code = await storeCodeForUser();

    const res = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri: "https://app.example.com/other-callback",
    });
    expect(res.status).toBe(401);

    const rightful = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri: REDIRECT_URI,
    });
    expect(rightful.status).toBe(200);
  });
});

describe("public clients and PKCE", () => {
  let publicClient: TestClient;
  let user: TestUser;

  const verifier = randomBytes(48).toString("base64url"); // 64 chars
  const challenge = createHash("sha256").update(verifier).digest("base64url");

  beforeAll(async () => {
    publicClient = await createTestClient("pkce-spa-app", {
      isPublic: true,
      redirectUris: [REDIRECT_URI],
    });
    user = await registerTestUser(publicClient, "pkce-user@example.com");
  });

  it("creates public clients without a secret", () => {
    expect(publicClient.clientSecret).toBeUndefined();
  });

  it("matches verifiers to challenges per RFC 7636", () => {
    expect(verifierMatchesChallenge(verifier, challenge)).toBe(true);
    expect(verifierMatchesChallenge("a".repeat(43), challenge)).toBe(false);
  });

  it("allows login and refresh without a secret", async () => {
    const login = await request(app)
      .post("/auth/login")
      .set("X-Forwarded-For", "10.98.0.1")
      .send({
        email: user.email,
        password: user.password,
        clientId: publicClient.clientId,
      });
    expect(login.status).toBe(200);

    const refresh = await request(app).post("/auth/refresh").send({
      refreshToken: login.body.refreshToken,
      clientId: publicClient.clientId,
      operationId: refreshOperationId(),
    });
    expect(refresh.status).toBe(200);
  });

  it("still requires the secret for confidential clients", async () => {
    const confidential = await createTestClient("pkce-confidential-app");
    const res = await request(app)
      .post("/auth/login")
      .set("X-Forwarded-For", "10.98.0.2")
      .send({
        email: "whoever@example.com",
        password: "irrelevant-pw",
        clientId: confidential.clientId,
      });
    expect(res.status).toBe(401);
    expect(res.body.code).toBe("INVALID_CLIENT");
  });

  it("requires a code_challenge to initiate OAuth", async () => {
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: publicClient.clientId,
      redirect_uri: REDIRECT_URI,
    });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("PKCE_REQUIRED");
  });

  it("carries the challenge through state when initiating", async () => {
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: publicClient.clientId,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    expect(res.status).toBe(302);

    const url = new URL(res.headers.location);
    const state = decryptState(url.searchParams.get("state")!);
    expect(state.codeChallenge).toBe(challenge);
  });

  async function storePkceCode(): Promise<string> {
    const code = generateAuthCode();
    await storeAuthCode(code, {
      userId: user.id,
      clientId: publicClient.id,
      appClientId: publicClient.clientId,
      redirectUri: REDIRECT_URI,
      codeChallenge: challenge,
    });
    return code;
  }

  it("exchanges a code with the correct verifier and no secret", async () => {
    const code = await storePkceCode();

    const res = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: publicClient.clientId,
      redirectUri: REDIRECT_URI,
      codeVerifier: verifier,
    });

    expect(res.status).toBe(200);
    expect(res.body.user.id).toBe(user.id);
    expect(res.body.accessToken).toBeTruthy();
  });

  it("rejects a wrong verifier", async () => {
    const code = await storePkceCode();

    const res = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: publicClient.clientId,
      redirectUri: REDIRECT_URI,
      codeVerifier: randomBytes(48).toString("base64url"),
    });

    expect(res.status).toBe(401);
    expect(res.body.code).toBe("INVALID_VERIFIER");

    const rightful = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: publicClient.clientId,
      redirectUri: REDIRECT_URI,
      codeVerifier: verifier,
    });
    expect(rightful.status).toBe(200);
  });

  it("rejects a missing verifier when the code carries a challenge", async () => {
    const code = await storePkceCode();

    const res = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: publicClient.clientId,
      redirectUri: REDIRECT_URI,
    });

    expect(res.status).toBe(401);
    expect(res.body.code).toBe("INVALID_VERIFIER");

    const rightful = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: publicClient.clientId,
      redirectUri: REDIRECT_URI,
      codeVerifier: verifier,
    });
    expect(rightful.status).toBe(200);
  });
});

describe("confidential clients may use PKCE too", () => {
  it("binds and verifies a challenge alongside the client secret", async () => {
    const client = await createTestClient("oauth-conf-pkce-app");
    const user = await registerTestUser(client, "conf-pkce@example.com");

    const verifier = randomBytes(48).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");

    const code = generateAuthCode();
    await storeAuthCode(code, {
      userId: user.id,
      clientId: client.id,
      appClientId: client.clientId,
      redirectUri: REDIRECT_URI,
      codeChallenge: challenge,
    });

    // The secret alone is not enough once a challenge was bound
    const withoutVerifier = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri: REDIRECT_URI,
    });
    expect(withoutVerifier.status).toBe(401);
    expect(withoutVerifier.body.code).toBe("INVALID_VERIFIER");

    const withVerifier = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri: REDIRECT_URI,
      codeVerifier: verifier,
    });
    expect(withVerifier.status).toBe(200);
    expect(withVerifier.body.user.id).toBe(user.id);
  });
});

describe("OAuth callback transaction binding", () => {
  let client: TestClient;
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeAll(async () => {
    const res = await request(app)
      .post("/clients")
      .set("X-Admin-Key", ADMIN_KEY)
      .send({ name: "oauth-callback-app", redirectUris: [REDIRECT_URI] });
    client = {
      id: res.body.id,
      clientId: res.body.clientId,
      clientSecret: res.body.clientSecret,
    };

    // The callback talks to the provider over fetch. Stand in for
    // Google so the full transaction can run inside the test.
    fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("https://oauth2.googleapis.com/token")) {
        return new Response(
          JSON.stringify({ access_token: "provider-token", token_type: "Bearer" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.startsWith("https://www.googleapis.com/oauth2/v2/userinfo")) {
        return new Response(
          JSON.stringify({
            email: "callback-user@example.com",
            verified_email: true,
            id: "google-1",
            name: "CB",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new Error(`Unexpected fetch in test: ${url}`);
    });
  });

  afterAll(() => {
    fetchSpy.mockRestore();
  });

  async function initiate(consumerState?: string): Promise<string> {
    const res = await request(app).get("/auth/oauth/google").query({
      client_id: client.clientId,
      redirect_uri: REDIRECT_URI,
      ...(consumerState && { state: consumerState }),
    });
    expect(res.status).toBe(302);
    return new URL(res.headers.location).searchParams.get("state")!;
  }

  it("echoes the consumer state on the success redirect", async () => {
    const platformState = await initiate("consumer-one-time-123");

    const cb = await request(app)
      .get("/auth/oauth/google/callback")
      .query({ code: "provider-code", state: platformState });

    expect(cb.status).toBe(302);
    const back = new URL(cb.headers.location);
    expect(back.origin + back.pathname).toBe(REDIRECT_URI);
    expect(back.searchParams.get("code")).toBeTruthy();
    expect(back.searchParams.get("state")).toBe("consumer-one-time-123");
  });

  it("echoes the consumer state on provider error redirects", async () => {
    const platformState = await initiate("consumer-err-456");
    const before = fetchSpy.mock.calls.length;

    const cb = await request(app)
      .get("/auth/oauth/google/callback")
      .query({ error: "access_denied", state: platformState });

    expect(cb.status).toBe(302);
    const back = new URL(cb.headers.location);
    expect(back.searchParams.get("error")).toBe("access_denied");
    expect(back.searchParams.get("state")).toBe("consumer-err-456");
    // The provider is never contacted for a denied transaction
    expect(fetchSpy.mock.calls.length).toBe(before);
  });

  it("rejects a state issued for a different provider", async () => {
    const platformState = await initiate();
    const before = fetchSpy.mock.calls.length;

    const cb = await request(app)
      .get("/auth/oauth/github/callback")
      .query({ code: "provider-code", state: platformState });

    expect(cb.status).toBe(400);
    expect(cb.body.code).toBe("PROVIDER_MISMATCH");
    expect(fetchSpy.mock.calls.length).toBe(before);
  });

  it("rejects state replay after a completed transaction", async () => {
    const platformState = await initiate("consumer-replay-789");

    const first = await request(app)
      .get("/auth/oauth/google/callback")
      .query({ code: "provider-code", state: platformState });
    expect(first.status).toBe(302);

    const before = fetchSpy.mock.calls.length;
    const replay = await request(app)
      .get("/auth/oauth/google/callback")
      .query({ code: "provider-code", state: platformState });

    expect(replay.status).toBe(400);
    expect(replay.body.code).toBe("STATE_ALREADY_USED");
    expect(fetchSpy.mock.calls.length).toBe(before);
  });

  it("rejects replay of a state consumed by an error redirect", async () => {
    const platformState = await initiate();

    const denied = await request(app)
      .get("/auth/oauth/google/callback")
      .query({ error: "access_denied", state: platformState });
    expect(denied.status).toBe(302);

    const reuse = await request(app)
      .get("/auth/oauth/google/callback")
      .query({ code: "provider-code", state: platformState });
    expect(reuse.status).toBe(400);
    expect(reuse.body.code).toBe("STATE_ALREADY_USED");
  });
});

describe("OAuth callback failure redirects", () => {
  let client: TestClient;
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  const behavior = {
    exchangeStatus: 200,
    exchangeBody: null as unknown,
    exchangeThrow: null as Error | null,
    exchangeRaw: null as string | null,
    profileStatus: 200,
    profileThrow: null as Error | null,
    profileRaw: null as string | null,
    googleId: "google-1",
    googleEmailVerified: true as boolean | undefined,
    email: "cb-fail@example.com" as string | undefined,
    githubEmailVerified: true,
    sawSignals: [] as Array<AbortSignal | null | undefined>,
  };

  beforeEach(() => {
    behavior.exchangeStatus = 200;
    behavior.exchangeBody = null;
    behavior.exchangeThrow = null;
    behavior.exchangeRaw = null;
    behavior.profileStatus = 200;
    behavior.profileThrow = null;
    behavior.profileRaw = null;
    behavior.googleId = "google-1";
    behavior.googleEmailVerified = true;
    behavior.email = "cb-fail@example.com";
    behavior.githubEmailVerified = true;
    behavior.sawSignals = [];
  });

  beforeAll(async () => {
    // GitHub is not configured in .env.test, enable it for this file's
    // process so the verified-email path can run
    const mutableEnv = env as { GITHUB_CLIENT_ID?: string; GITHUB_CLIENT_SECRET?: string };
    mutableEnv.GITHUB_CLIENT_ID = "test-github-client-id";
    mutableEnv.GITHUB_CLIENT_SECRET = "test-github-client-secret";

    const res = await request(app)
      .post("/clients")
      .set("X-Admin-Key", ADMIN_KEY)
      .send({ name: "oauth-cbfail-app", redirectUris: [REDIRECT_URI] });
    client = {
      id: res.body.id,
      clientId: res.body.clientId,
      clientSecret: res.body.clientSecret,
    };

    fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      behavior.sawSignals.push(init?.signal);
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), {
          status,
          headers: { "Content-Type": "application/json" },
        });

      if (
        url.startsWith("https://oauth2.googleapis.com/token") ||
        url.startsWith("https://github.com/login/oauth/access_token")
      ) {
        if (behavior.exchangeThrow) throw behavior.exchangeThrow;
        if (behavior.exchangeRaw !== null) {
          return new Response(behavior.exchangeRaw, { status: 200 });
        }
        if (behavior.exchangeStatus !== 200) {
          return json({ error: "upstream detail that must never leak" }, behavior.exchangeStatus);
        }
        if (behavior.exchangeBody !== null) {
          return json(behavior.exchangeBody, 200);
        }
        return json({ access_token: "provider-token", token_type: "Bearer" });
      }
      if (url.startsWith("https://www.googleapis.com/oauth2/v2/userinfo")) {
        if (behavior.profileThrow) throw behavior.profileThrow;
        if (behavior.profileRaw !== null) {
          return new Response(behavior.profileRaw, { status: 200 });
        }
        if (behavior.profileStatus !== 200) return json({}, behavior.profileStatus);
        return json({
          email: behavior.email,
          verified_email: behavior.googleEmailVerified,
          id: behavior.googleId,
          name: "CB",
        });
      }
      if (url.startsWith("https://api.github.com/user/emails")) {
        return json([
          { email: behavior.email, primary: true, verified: behavior.githubEmailVerified },
        ]);
      }
      if (url.startsWith("https://api.github.com/user")) {
        if (behavior.profileThrow) throw behavior.profileThrow;
        return json({ id: 7788, login: "cbfail", name: null, email: null });
      }
      throw new Error(`Unexpected fetch in test: ${url}`);
    });
  });

  afterAll(() => {
    fetchSpy.mockRestore();
  });

  async function initiate(provider: string, consumerState?: string): Promise<string> {
    const res = await request(app).get(`/auth/oauth/${provider}`).query({
      client_id: client.clientId,
      redirect_uri: REDIRECT_URI,
      ...(consumerState && { state: consumerState }),
    });
    expect(res.status).toBe(302);
    return new URL(res.headers.location).searchParams.get("state")!;
  }

  async function callback(provider: string, platformState: string) {
    return request(app)
      .get(`/auth/oauth/${provider}/callback`)
      .query({ code: "provider-code", state: platformState });
  }

  it("redirects exchange failures with a stable code and no upstream detail", async () => {
    behavior.exchangeStatus = 502;
    const state = await initiate("google", "cs-exchange");

    const res = await callback("google", state);
    expect(res.status).toBe(302);
    const back = new URL(res.headers.location);
    expect(back.origin + back.pathname).toBe(REDIRECT_URI);
    expect(back.searchParams.get("error")).toBe("exchange_failed");
    expect(back.searchParams.get("state")).toBe("cs-exchange");
    expect(res.headers.location).not.toContain("upstream");
  });

  it("redirects profile fetch failures", async () => {
    behavior.profileStatus = 500;
    const state = await initiate("google");

    const res = await callback("google", state);
    expect(res.status).toBe(302);
    expect(new URL(res.headers.location).searchParams.get("error")).toBe("profile_failed");
  });

  it("redirects a GitHub account with no verified email", async () => {
    behavior.githubEmailVerified = false;
    const state = await initiate("github", "cs-unverified");

    const res = await callback("github", state);
    expect(res.status).toBe(302);
    const back = new URL(res.headers.location);
    expect(back.searchParams.get("error")).toBe("email_unverified");
    expect(back.searchParams.get("state")).toBe("cs-unverified");
  });

  it("redirects a Google account with unverified or missing email", async () => {
    behavior.googleEmailVerified = false;
    const state1 = await initiate("google", "cs-google-unverified");
    const res1 = await callback("google", state1);
    expect(res1.status).toBe(302);
    const back1 = new URL(res1.headers.location);
    expect(back1.searchParams.get("error")).toBe("email_unverified");
    expect(back1.searchParams.get("state")).toBe("cs-google-unverified");

    behavior.googleEmailVerified = true;
    behavior.email = "";
    const state2 = await initiate("google");
    const res2 = await callback("google", state2);
    expect(res2.status).toBe(302);
    expect(new URL(res2.headers.location).searchParams.get("error")).toBe("email_unverified");
  });

  it("maps GitHub HTTP 200 token errors to exchange_failed", async () => {
    behavior.exchangeBody = {
      error: "bad_verification_code",
      error_description: "The code passed is incorrect or expired.",
    };
    const callsBefore = fetchSpy.mock.calls.length;
    const state = await initiate("github", "cs-gh-200-err");

    const res = await callback("github", state);
    expect(res.status).toBe(302);
    const back = new URL(res.headers.location);
    expect(back.searchParams.get("error")).toBe("exchange_failed");
    expect(back.searchParams.get("state")).toBe("cs-gh-200-err");
    // Only the token endpoint was called; /user was never reached
    expect(fetchSpy.mock.calls.length - callsBefore).toBe(1);
    expect(behavior.sawSignals[0]).toBeInstanceOf(AbortSignal);
  });

  it("redirects cleanly on provider network, timeout and parse failures", async () => {
    behavior.exchangeThrow = new TypeError("fetch failed");
    const exNet = await callback("google", await initiate("google", "cs-net"));
    expect(exNet.status).toBe(302);
    expect(new URL(exNet.headers.location).searchParams.get("error")).toBe("exchange_failed");
    expect(new URL(exNet.headers.location).searchParams.get("state")).toBe("cs-net");

    behavior.exchangeThrow = null;
    behavior.exchangeRaw = "<html>bad gateway</html>";
    const exParse = await callback("google", await initiate("google"));
    expect(exParse.status).toBe(302);
    expect(new URL(exParse.headers.location).searchParams.get("error")).toBe("exchange_failed");

    behavior.exchangeRaw = null;
    behavior.profileThrow = new DOMException("The operation timed out", "TimeoutError");
    const profNet = await callback("google", await initiate("google"));
    expect(profNet.status).toBe(302);
    expect(new URL(profNet.headers.location).searchParams.get("error")).toBe("profile_failed");

    behavior.profileThrow = null;
    behavior.profileRaw = "not-json";
    const profParse = await callback("google", await initiate("google"));
    expect(profParse.status).toBe(302);
    expect(new URL(profParse.headers.location).searchParams.get("error")).toBe("profile_failed");
    expect(behavior.sawSignals.every((s) => s instanceof AbortSignal)).toBe(true);
  });

  it("redirects an email already linked to another provider identity", async () => {
    behavior.email = "cb-mismatch@example.com";
    const first = await callback("google", await initiate("google"));
    expect(new URL(first.headers.location).searchParams.get("code")).toBeTruthy();

    behavior.googleId = "google-2";
    const res = await callback("google", await initiate("google"));
    expect(res.status).toBe(302);
    expect(new URL(res.headers.location).searchParams.get("error")).toBe("account_mismatch");
  });

  it("redirects a deactivated user instead of signing them in", async () => {
    behavior.email = "cb-inactive@example.com";
    const first = await callback("google", await initiate("google"));
    expect(new URL(first.headers.location).searchParams.get("code")).toBeTruthy();

    await db
      .update(users)
      .set({ isActive: false })
      .where(eq(users.email, "cb-inactive@example.com"));

    const res = await callback("google", await initiate("google"));
    expect(res.status).toBe(302);
    expect(new URL(res.headers.location).searchParams.get("error")).toBe("account_inactive");
  });
});

describe("OAuth registration policy and account linking security", () => {
  let openClient: TestClient;
  let closedClient: TestClient;
  let closedAdmin: TestUser;
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  const providerProfile = {
    email: "placeholder@example.com",
    googleId: "google-sec-1",
  };

  beforeAll(async () => {
    openClient = await createTestClient("oauth-linking-open-app", {
      redirectUris: [REDIRECT_URI],
    });

    // Provision a client, seed a provisioning admin, then close self-registration
    closedClient = await createTestClient("oauth-linking-closed-app", {
      redirectUris: [REDIRECT_URI],
    });
    await seedDefaultRole(closedClient.id, [
      { resource: "users", action: "write" },
    ]);
    closedAdmin = await registerTestUser(
      closedClient,
      "closed-admin@example.com"
    );
    const closeRes = await request(app)
      .patch(`/clients/${closedClient.id}`)
      .set("X-Admin-Key", ADMIN_KEY)
      .send({ allowUserRegistration: false });
    expect(closeRes.status).toBe(200);

    fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      const json = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });

      if (url.startsWith("https://oauth2.googleapis.com/token")) {
        return json({ access_token: "provider-token", token_type: "Bearer" });
      }
      if (url.startsWith("https://www.googleapis.com/oauth2/v2/userinfo")) {
        return json({
          email: providerProfile.email,
          verified_email: true,
          id: providerProfile.googleId,
          name: "OAuth User",
        });
      }
      throw new Error(`Unexpected fetch in test: ${url}`);
    });
  });

  afterAll(() => {
    fetchSpy.mockRestore();
  });

  async function runGoogleOAuth(
    targetClient: TestClient,
    email: string,
    googleId: string,
    consumerState?: string
  ) {
    providerProfile.email = email;
    providerProfile.googleId = googleId;

    const init = await request(app).get("/auth/oauth/google").query({
      client_id: targetClient.clientId,
      redirect_uri: REDIRECT_URI,
      ...(consumerState && { state: consumerState }),
    });
    expect(init.status).toBe(302);
    const platformState = new URL(init.headers.location).searchParams.get("state")!;

    return request(app)
      .get("/auth/oauth/google/callback")
      .query({ code: "provider-code", state: platformState });
  }

  it("refuses unprovisioned OAuth sign-in when allowUserRegistration is false", async () => {
    const cb = await runGoogleOAuth(
      closedClient,
      "unprovisioned-oauth@example.com",
      "google-unprov-1",
      "cs-closed-1"
    );

    expect(cb.status).toBe(302);
    const back = new URL(cb.headers.location);
    expect(back.origin + back.pathname).toBe(REDIRECT_URI);
    expect(back.searchParams.get("error")).toBe("registration_disabled");
    expect(back.searchParams.get("state")).toBe("cs-closed-1");
    expect(back.searchParams.get("code")).toBeNull();

    const rows = await db
      .select({ id: users.id })
      .from(users)
      .where(
        and(
          eq(users.clientId, closedClient.id),
          eq(users.email, "unprovisioned-oauth@example.com")
        )
      );
    expect(rows).toHaveLength(0);
  });

  it("allows pre-provisioned users to sign in via OAuth when allowUserRegistration is false", async () => {
    const provisioned = await request(app)
      .post("/users")
      .set("Authorization", `Bearer ${closedAdmin.accessToken}`)
      .send({ email: "provisioned-oauth@example.com", sendInvite: false });
    expect(provisioned.status).toBe(201);

    const cb = await runGoogleOAuth(
      closedClient,
      "provisioned-oauth@example.com",
      "google-prov-1"
    );

    expect(cb.status).toBe(302);
    const back = new URL(cb.headers.location);
    const code = back.searchParams.get("code");
    expect(code).toBeTruthy();
    expect(back.searchParams.get("error")).toBeNull();

    const tokenRes = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: closedClient.clientId,
      clientSecret: closedClient.clientSecret,
      redirectUri: REDIRECT_URI,
    });
    expect(tokenRes.status).toBe(200);
    expect(tokenRes.body.user.id).toBe(provisioned.body.id);
  });

  it("clears unverified password and revokes sessions when linking OAuth", async () => {
    // Attacker pre-registers the victim's email before the victim ever signs in
    const attacker = await registerTestUser(
      openClient,
      "pre-takeover@example.com",
      "attacker-password-1"
    );

    // Victim signs in with Google (verified email)
    const cb = await runGoogleOAuth(
      openClient,
      "pre-takeover@example.com",
      "google-victim-1"
    );
    expect(cb.status).toBe(302);
    const code = new URL(cb.headers.location).searchParams.get("code");
    expect(code).toBeTruthy();

    // Victim completes the OAuth exchange
    const exchange = await request(app).post("/auth/oauth/token").send({
      code,
      clientId: openClient.clientId,
      clientSecret: openClient.clientSecret,
      redirectUri: REDIRECT_URI,
    });
    expect(exchange.status).toBe(200);
    expect(exchange.body.user.id).toBe(attacker.id);

    // Unverified password is gone and the account is now linked and verified
    const [row] = await db
      .select()
      .from(users)
      .where(eq(users.id, attacker.id));
    expect(row.passwordHash).toBeNull();
    expect(row.emailVerified).toBe(true);
    expect(row.oauthProvider).toBe("google");
    expect(row.oauthProviderId).toBe("google-victim-1");

    // Attacker's password login fails
    const pwLogin = await request(app)
      .post("/auth/login")
      .set("X-Forwarded-For", uniqueIp())
      .send({
        email: attacker.email,
        password: attacker.password,
        clientId: openClient.clientId,
        clientSecret: openClient.clientSecret,
      });
    expect(pwLogin.status).toBe(401);
    expect(pwLogin.body.code).toBe("INVALID_CREDENTIALS");

    // Attacker's pre-existing refresh token is revoked
    const refresh = await request(app).post("/auth/refresh").send({
      refreshToken: attacker.refreshToken,
      clientId: openClient.clientId,
      clientSecret: openClient.clientSecret,
      operationId: refreshOperationId(),
    });
    expect(refresh.status).toBe(401);

    // Audit trail records the link with passwordCleared: true
    const linkedLogs = await db
      .select()
      .from(auditLogs)
      .where(
        and(
          eq(auditLogs.clientId, openClient.id),
          eq(auditLogs.action, "oauth.linked"),
          eq(auditLogs.actorId, attacker.id)
        )
      );
    expect(linkedLogs).toHaveLength(1);
    expect(linkedLogs[0].details).toEqual({
      provider: "google",
      passwordCleared: true,
    });
  });

  it("preserves password and sessions when linking OAuth onto a verified account", async () => {
    const existing = await registerTestUser(
      openClient,
      "verified-link@example.com",
      "legit-password-1"
    );
    await db
      .update(users)
      .set({ emailVerified: true })
      .where(eq(users.id, existing.id));

    const cb = await runGoogleOAuth(
      openClient,
      "verified-link@example.com",
      "google-verified-1"
    );
    expect(cb.status).toBe(302);
    expect(new URL(cb.headers.location).searchParams.get("code")).toBeTruthy();

    // Password login still works
    const pwLogin = await request(app)
      .post("/auth/login")
      .set("X-Forwarded-For", uniqueIp())
      .send({
        email: existing.email,
        password: existing.password,
        clientId: openClient.clientId,
        clientSecret: openClient.clientSecret,
      });
    expect(pwLogin.status).toBe(200);

    // Existing refresh token still works
    const refresh = await request(app).post("/auth/refresh").send({
      refreshToken: existing.refreshToken,
      clientId: openClient.clientId,
      clientSecret: openClient.clientSecret,
      operationId: refreshOperationId(),
    });
    expect(refresh.status).toBe(200);

    // Audit trail records the link with passwordCleared: false
    const linkedLogs = await db
      .select()
      .from(auditLogs)
      .where(
        and(
          eq(auditLogs.clientId, openClient.id),
          eq(auditLogs.action, "oauth.linked"),
          eq(auditLogs.actorId, existing.id)
        )
      );
    expect(linkedLogs).toHaveLength(1);
    expect(linkedLogs[0].details).toEqual({
      provider: "google",
      passwordCleared: false,
    });
  });
});
