import { describe, it, expect } from "vitest";
import { parseEnv } from "../src/utils/env";

const base = {
  DATABASE_URL: "postgresql://user:pass@localhost:5432/identity_test",
  JWT_SECRET: "a-jwt-secret-that-is-at-least-32-chars",
  ADMIN_KEY: "an-admin-key",
};

const keys = {
  JWT_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\\nX\\n-----END PRIVATE KEY-----",
  JWT_PUBLIC_KEY: "-----BEGIN PUBLIC KEY-----\\nY\\n-----END PUBLIC KEY-----",
};

describe("environment guardrails", () => {
  it("allows development without signing keys, the HS256 fallback", () => {
    const env = parseEnv(base);
    expect(env.NODE_ENV).toBe("development");
  });

  it("refuses production without signing keys", () => {
    expect(() => parseEnv({ ...base, NODE_ENV: "production" })).toThrow(
      /required in production/
    );
  });

  it("allows production with the key pair configured", () => {
    const env = parseEnv({ ...base, NODE_ENV: "production", ...keys });
    expect(env.NODE_ENV).toBe("production");
  });

  it("refuses half a key pair in any environment", () => {
    expect(() =>
      parseEnv({ ...base, JWT_PRIVATE_KEY: keys.JWT_PRIVATE_KEY })
    ).toThrow(/configured together/);
  });

  it("listens on all interfaces unless BIND_HOST names one", () => {
    expect(parseEnv(base).BIND_HOST).toBeUndefined();
    expect(parseEnv({ ...base, BIND_HOST: "" }).BIND_HOST).toBeUndefined();
    expect(parseEnv({ ...base, BIND_HOST: "127.0.0.1" }).BIND_HOST).toBe("127.0.0.1");
  });

  it("validates JWT_ACCESS_EXPIRY duration format", () => {
    for (const valid of ["30s", "15m", "1h", "7d"]) {
      expect(parseEnv({ ...base, JWT_ACCESS_EXPIRY: valid }).JWT_ACCESS_EXPIRY).toBe(valid);
    }
    for (const invalid of ["2 hours", "0m", "-5m", "15", "15ms", ""]) {
      expect(() => parseEnv({ ...base, JWT_ACCESS_EXPIRY: invalid })).toThrow(
        /JWT_ACCESS_EXPIRY/
      );
    }
  });

  it("validates JWT_PREVIOUS_PUBLIC_KEY and JWT_PREVIOUS_KEY_ID pairing", () => {
    const valid = parseEnv({
      ...base,
      ...keys,
      JWT_KEY_ID: "v2",
      JWT_PREVIOUS_PUBLIC_KEY: keys.JWT_PUBLIC_KEY,
      JWT_PREVIOUS_KEY_ID: "v1",
    });
    expect(valid.JWT_PREVIOUS_KEY_ID).toBe("v1");

    expect(() =>
      parseEnv({ ...base, ...keys, JWT_PREVIOUS_PUBLIC_KEY: keys.JWT_PUBLIC_KEY })
    ).toThrow(/configured together/);

    expect(() =>
      parseEnv({ ...base, ...keys, JWT_PREVIOUS_KEY_ID: "v1" })
    ).toThrow(/configured together/);

    expect(() =>
      parseEnv({
        ...base,
        JWT_PREVIOUS_PUBLIC_KEY: keys.JWT_PUBLIC_KEY,
        JWT_PREVIOUS_KEY_ID: "v1",
      })
    ).toThrow(/requires JWT_PRIVATE_KEY and JWT_PUBLIC_KEY/);

    expect(() =>
      parseEnv({
        ...base,
        ...keys,
        JWT_KEY_ID: "v1",
        JWT_PREVIOUS_PUBLIC_KEY: keys.JWT_PUBLIC_KEY,
        JWT_PREVIOUS_KEY_ID: "v1",
      })
    ).toThrow(/must differ from JWT_KEY_ID/);
  });
});
