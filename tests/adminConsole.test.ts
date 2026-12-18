import { describe, expect, it } from "vitest";
import request from "supertest";
import app from "../src/app";

describe("admin console", () => {
  it("serves the console shell", async () => {
    const res = await request(app).get("/admin");

    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toContain("text/html");
    expect(res.text).toContain("Identity Admin");
    expect(res.text).toContain("/admin/app.js");
  });

  it("serves console assets", async () => {
    const script = await request(app).get("/admin/app.js");
    expect(script.status).toBe(200);
    expect(script.headers["content-type"]).toContain("javascript");
    expect(script.text).toContain("identityAdminSettings");
    expect(script.text).toContain("sessionStorage.setItem(settingsKey");
    expect(script.text).toContain("localStorage.removeItem(settingsKey)");
    expect(script.text).not.toContain("localStorage.setItem(");

    const css = await request(app).get("/admin/styles.css");
    expect(css.status).toBe(200);
    expect(css.headers["content-type"]).toContain("text/css");
    expect(css.text).toContain(".shell");
  });

  it("offers an explicit credential clear action", async () => {
    const res = await request(app).get("/admin");

    expect(res.status).toBe(200);
    expect(res.text).toContain('id="clearCredentials"');
  });

  it("includes client edit, role management and audit pagination controls", async () => {
    const html = await request(app).get("/admin");
    expect(html.status).toBe(200);
    expect(html.text).toContain('id="editClientForm"');
    expect(html.text).toContain('id="editRolePermissionsForm"');
    expect(html.text).toContain('id="manageUserRolesForm"');
    expect(html.text).toContain('id="manageServiceAccountRolesForm"');
    expect(html.text).toContain('id="loadMoreAudit"');

    const script = await request(app).get("/admin/app.js");
    expect(script.status).toBe(200);
    expect(script.text).toContain("client.isPublic");
    expect(script.text).toContain("nextCursor");
    expect(script.text).toContain("nextBefore");
    expect(script.text).toContain("Overview failed:");
    expect(script.text).toContain("/roles/assign");
    expect(script.text).toContain("/roles/revoke");
  });
});
