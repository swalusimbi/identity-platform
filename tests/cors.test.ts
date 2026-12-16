import { describe, it, expect } from "vitest";
import express from "express";
import cors from "cors";
import request from "supertest";
import app, { corsOrigins, resolveAllowedOrigins } from "../src/app";

// The suite runs with NODE_ENV=development and no CORS_ORIGINS
describe("CORS in development", () => {
  const preflight = (origin: string) =>
    request(app)
      .options("/auth/login")
      .set("Origin", origin)
      .set("Access-Control-Request-Method", "POST");

  it("allows localhost frontends on any port", async () => {
    for (const origin of [
      "http://localhost:5173",
      "http://127.0.0.1:3000",
      "http://[::1]:8080",
      "http://localhost",
    ]) {
      const res = await preflight(origin);
      expect(res.headers["access-control-allow-origin"]).toBe(origin);
      expect(res.headers["access-control-allow-credentials"]).toBe("true");
    }
  });

  it("refuses other origins", async () => {
    for (const origin of [
      "https://evil.example.com",
      "http://localhost.evil.example.com",
      "http://192.168.1.20:5173",
    ]) {
      const res = await preflight(origin);
      expect(res.headers["access-control-allow-origin"]).toBeUndefined();
    }
  });
});

describe("CORS wildcard parsing and production anchoring (REV-08)", () => {
  it("anchors wildcard entries to HTTPS subdomains in production", async () => {
    const allowed = resolveAllowedOrigins(
      "https://exact.example.org, , *., *.example.com, ",
      "production"
    );
    expect(allowed).not.toBe(false);
    expect(Array.isArray(allowed) && allowed).toHaveLength(2);

    const testApp = express();
    testApp.use(cors({ origin: allowed, credentials: true }));
    testApp.post("/ping", (_req, res) => res.json({ ok: true }));

    for (const origin of [
      "https://exact.example.org",
      "https://app.example.com",
      "https://a.b.example.com",
      "https://tenant-1.example.com",
    ]) {
      const res = await request(testApp)
        .options("/ping")
        .set("Origin", origin)
        .set("Access-Control-Request-Method", "POST");
      expect(res.headers["access-control-allow-origin"]).toBe(origin);
    }

    for (const rejected of [
      "http://app.example.com",
      "https://example.com",
      "https://app.example.com:8443",
      "https://evil.example.com.attacker.com",
      "https://user@app.example.com",
      "https://evil-example.com",
      "javascript:a.example.com",
      "http://localhost:5173",
    ]) {
      const res = await request(testApp)
        .options("/ping")
        .set("Origin", rejected)
        .set("Access-Control-Request-Method", "POST");
      expect(res.headers["access-control-allow-origin"]).toBeUndefined();
    }
  });

  it("returns false in production when CORS_ORIGINS has only blank or empty wildcard entries", () => {
    expect(resolveAllowedOrigins(" , , *. ", "production")).toBe(false);
    expect(resolveAllowedOrigins(undefined, "production")).toBe(false);
  });

  it("permits HTTP and ports for wildcards outside production while still rejecting malformed origins", () => {
    const [pattern] = corsOrigins("*.example.com", false);
    expect(pattern).toBeInstanceOf(RegExp);
    const regex = pattern as RegExp;

    expect(regex.test("http://app.example.com")).toBe(true);
    expect(regex.test("http://app.example.com:5173")).toBe(true);
    expect(regex.test("https://sub.app.example.com")).toBe(true);
    expect(regex.test("https://user@app.example.com")).toBe(false);
    expect(regex.test("https://evil-example.com")).toBe(false);
    expect(regex.test("https://app.example.com.attacker.com")).toBe(false);
  });
});
