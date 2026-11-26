import assert from "node:assert/strict";
import test from "node:test";
import { createLocalRuntime } from "../src/ops/bootstrap.ts";
import { escapeHtml, UI_CSP_HEADER } from "../src/ui/render.ts";

test("UI shell, CSS, and client script enforce strict CSP, HTML escaping, and zero unsafe DOM sinks", async () => {
  const escaped = escapeHtml("<script>alert('xss')</script>\"&");
  assert.equal(
    escaped,
    "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;&quot;&amp;",
  );

  const runtime = createLocalRuntime();
  const htmlRes = await runtime.app.handle({
    method: "GET",
    url: "/ui",
    headers: {},
    body: new Uint8Array(0),
  });
  assert.equal(htmlRes.status, 200);
  assert.equal(htmlRes.headers["content-security-policy"], UI_CSP_HEADER);
  assert.equal(htmlRes.headers["x-frame-options"], "DENY");
  assert.equal(htmlRes.headers["cache-control"], "no-store");
  const htmlText = htmlRes.body.toString("utf8");
  assert.match(htmlText, /Glasshouse Control Plane/);
  assert.doesNotMatch(htmlText, /unsafe-inline/);

  const cssRes = await runtime.app.handle({
    method: "GET",
    url: "/ui/styles.css",
    headers: {},
    body: new Uint8Array(0),
  });
  assert.equal(cssRes.status, 200);
  assert.equal(cssRes.headers["content-type"], "text/css; charset=utf-8");

  const jsRes = await runtime.app.handle({
    method: "GET",
    url: "/ui/app.js",
    headers: {},
    body: new Uint8Array(0),
  });
  assert.equal(jsRes.status, 200);
  const jsText = jsRes.body.toString("utf8");
  assert.equal(jsText.includes("innerHTML"), false);
  assert.equal(jsText.includes("localStorage"), false);
  assert.equal(jsText.includes("eval("), false);
});

test("UI state reflects server-enforced roles and omits plaintext asset bytes and secrets", async () => {
  const runtime = createLocalRuntime({
    scanner: {
      async scan() {
        return { verdict: "clean", engine: "ui-test-scanner" };
      },
    },
  });

  runtime.memberships.grant("user-admin", "org-ui", "proj-ui", "administrator");
  runtime.memberships.grant("user-viewer", "org-ui", "proj-ui", "viewer");

  const uploaded = await runtime.vault.uploadAsset(
    {
      organizationId: "org-ui",
      projectId: "proj-ui",
      actorUserId: "user-admin",
      requestId: "req-ui-upload",
    },
    {
      mediaType: "text/plain",
      classification: "restricted",
      bytes: Buffer.from("TOP SECRET SCREENPLAY LINE SHOULD NEVER APPEAR IN UI STATE", "utf8"),
    },
  );
  assert.ok(uploaded.asset.id);

  await runtime.webhooks.registerEndpoint(
    {
      organizationId: "org-ui",
      projectId: "proj-ui",
      actorUserId: "user-admin",
      requestId: "req-ui-webhook",
    },
    {
      url: "https://hooks.partner.example/ui",
      events: ["task.completed"],
    },
  );

  const adminToken = await runtime.apiTokens.issue(
    { userId: "user-admin", organizationId: "org-ui", projectRoles: {} },
    { scopes: ["assets:read"], expiresAt: new Date(Date.now() + 60_000) },
  );
  const viewerToken = await runtime.apiTokens.issue(
    { userId: "user-viewer", organizationId: "org-ui", projectRoles: {} },
    { scopes: ["assets:read"], expiresAt: new Date(Date.now() + 60_000) },
  );

  const adminRes = await runtime.app.handle({
    method: "GET",
    url: "/v1/projects/proj-ui/ui-state",
    headers: { authorization: `Bearer ${adminToken}` },
    body: new Uint8Array(0),
  });
  assert.equal(adminRes.status, 200);
  const adminJsonText = adminRes.body.toString("utf8");
  const adminState = JSON.parse(adminJsonText) as {
    actorRole: string;
    capabilities: Record<string, boolean>;
    assetCounts: { total: number; quarantined: number };
  };
  assert.equal(adminState.actorRole, "administrator");
  assert.equal(adminState.capabilities.canUploadAssets, true);
  assert.equal(adminState.capabilities.canManagePolicies, true);
  assert.equal(adminState.capabilities.canDeleteAssets, true);
  assert.equal(adminState.assetCounts.total, 1);
  assert.equal(adminState.assetCounts.quarantined, 1);
  assert.equal(adminJsonText.includes("TOP SECRET SCREENPLAY LINE"), false);
  assert.equal(adminJsonText.includes("signingSecret\":\""), false);

  const viewerRes = await runtime.app.handle({
    method: "GET",
    url: "/v1/projects/proj-ui/ui-state",
    headers: { authorization: `Bearer ${viewerToken}` },
    body: new Uint8Array(0),
  });
  assert.equal(viewerRes.status, 200);
  const viewerState = JSON.parse(viewerRes.body.toString("utf8")) as {
    actorRole: string;
    capabilities: Record<string, boolean>;
  };
  assert.equal(viewerState.actorRole, "viewer");
  assert.equal(viewerState.capabilities.canUploadAssets, false);
  assert.equal(viewerState.capabilities.canManagePolicies, false);
  assert.equal(viewerState.capabilities.canExecuteTasks, false);
  assert.equal(viewerState.capabilities.canDeleteAssets, false);
});
