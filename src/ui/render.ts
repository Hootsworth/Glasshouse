export const UI_CSP_HEADER =
  "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderConsoleHtml(options: {
  readonly deploymentPosture: string;
  readonly version: string;
}): string {
  const posture = escapeHtml(options.deploymentPosture);
  const version = escapeHtml(options.version);
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Glasshouse Control Plane</title>
  <link rel="stylesheet" href="/ui/styles.css" />
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <h1>Glasshouse</h1>
      <span class="badge" id="posture-badge">Posture: ${posture}</span>
      <span class="badge muted">v${version}</span>
    </div>
    <p class="subtitle">IP-aware AI computation gateway &mdash; fail-closed controls enforced server-side</p>
  </header>

  <nav class="nav" aria-label="Primary sections">
    <a href="#dashboard">Dashboard</a>
    <a href="#assets">Asset Workspace</a>
    <a href="#policy">Policy Center</a>
    <a href="#tasks">Task Transparency</a>
    <a href="#developer">Developer Surface</a>
  </nav>

  <main class="container">
    <section class="card notice" aria-live="polite" id="status-banner">
      <strong>Disclosure &amp; Security Notice:</strong>
      External providers can inspect transformed payloads they receive; transformations reduce direct exposure heuristically without guaranteeing resistance to semantic reconstruction.
    </section>

    <section class="card" id="auth-panel">
      <h2>Session Connection</h2>
      <p>Credentials are held only in page memory and never written to browser storage.</p>
      <form id="connect-form" class="form-row">
        <label for="project-id">Project ID</label>
        <input id="project-id" name="projectId" type="text" required placeholder="project UUID or slug" />
        <label for="bearer-token">Bearer Token</label>
        <input id="bearer-token" name="token" type="password" required autocomplete="off" placeholder="gh_... or ghs_..." />
        <button type="submit" id="connect-btn">Load Workspace</button>
      </form>
      <p id="role-summary" class="meta">Not connected.</p>
    </section>

    <section class="grid" id="dashboard">
      <article class="card">
        <h2>Project Dashboard</h2>
        <dl class="stats" id="dashboard-stats">
          <div><dt>Total Assets</dt><dd id="stat-total">0</dd></div>
          <div><dt>Available</dt><dd id="stat-available">0</dd></div>
          <div><dt>Quarantined</dt><dd id="stat-quarantined">0</dd></div>
          <div><dt>Stored Policies</dt><dd id="stat-policies">0</dd></div>
          <div><dt>Providers</dt><dd id="stat-providers">0</dd></div>
          <div><dt>Webhooks</dt><dd id="stat-webhooks">0</dd></div>
        </dl>
      </article>

      <article class="card" id="policy">
        <h2>Policy Center</h2>
        <p class="meta">Restrictive inheritance applies strictly server-side; disabled actions match server role.</p>
        <pre id="policy-view" class="code-box">Connect to inspect resolved policy layers.</pre>
      </article>
    </section>

    <section class="card" id="assets">
      <h2>Asset Workspace</h2>
      <form id="upload-form" class="form-row">
        <label for="asset-classification">Classification</label>
        <select id="asset-classification" name="classification">
          <option value="internal">internal</option>
          <option value="confidential">confidential</option>
          <option value="restricted">restricted</option>
          <option value="public">public</option>
        </select>
        <label for="asset-content">Plaintext UTF-8 Asset</label>
        <input id="asset-content" name="content" type="text" placeholder="Enter text asset to encrypt into vault" />
        <button type="submit" id="upload-btn" disabled>Upload Encrypted Asset</button>
      </form>
      <table class="data-table">
        <thead>
          <tr><th>Asset ID</th><th>Media Type</th><th>Classification</th><th>Status</th><th>Version</th></tr>
        </thead>
        <tbody id="assets-tbody"></tbody>
      </table>
    </section>

    <section class="grid">
      <article class="card" id="tasks">
        <h2>Task Transparency</h2>
        <form id="receipt-form" class="form-row">
          <label for="receipt-task-id">Task ID</label>
          <input id="receipt-task-id" name="taskId" type="text" placeholder="task UUID" />
          <button type="submit" id="receipt-btn" disabled>Inspect Content-Free Receipt</button>
        </form>
        <pre id="receipt-view" class="code-box">No disclosure receipt loaded.</pre>
      </article>

      <article class="card" id="developer">
        <h2>Developer Surface</h2>
        <ul id="provider-list" class="meta-list"></ul>
        <ul id="webhook-list" class="meta-list"></ul>
        <p class="meta">OpenAPI 3.1.0 schema lives in <code>docs/openapi.json</code> and TypeScript client in <code>src/sdk/client.ts</code>.</p>
      </article>
    </section>
  </main>

  <script src="/ui/app.js" defer></script>
</body>
</html>
`;
}

export function renderConsoleCss(): string {
  return `:root {
  color-scheme: light dark;
  --bg: #0f172a;
  --surface: #1e293b;
  --text: #f8fafc;
  --muted: #94a3b8;
  --border: #334155;
  --accent: #38bdf8;
  --notice-bg: #172554;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.topbar, .nav, .container { max-width: 1100px; margin: 0 auto; padding: 1rem 1.25rem; }
.brand { display: flex; gap: 0.75rem; align-items: center; flex-wrap: wrap; }
.brand h1 { margin: 0; font-size: 1.5rem; }
.subtitle { margin: 0.25rem 0 0; color: var(--muted); }
.badge {
  display: inline-block;
  padding: 0.15rem 0.55rem;
  border-radius: 999px;
  border: 1px solid var(--accent);
  font-size: 0.85rem;
}
.badge.muted { border-color: var(--border); color: var(--muted); }
.nav { display: flex; gap: 1rem; flex-wrap: wrap; border-bottom: 1px solid var(--border); }
.nav a { color: var(--accent); text-decoration: none; font-weight: 600; }
.nav a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1rem; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 0.5rem;
  padding: 1rem 1.25rem;
  margin-bottom: 1rem;
}
.card.notice { background: var(--notice-bg); border-color: var(--accent); }
.form-row { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-bottom: 0.75rem; }
input, select, button {
  padding: 0.45rem 0.65rem;
  border-radius: 0.35rem;
  border: 1px solid var(--border);
  background: var(--bg);
  color: var(--text);
}
button { cursor: pointer; background: #0369a1; border-color: var(--accent); font-weight: 600; }
button:disabled { opacity: 0.45; cursor: not-allowed; }
.stats { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0.5rem; margin: 0; }
.stats dt { font-size: 0.8rem; color: var(--muted); }
.stats dd { margin: 0; font-size: 1.25rem; font-weight: 700; }
.data-table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
.data-table th, .data-table td {
  text-align: left;
  padding: 0.45rem;
  border-bottom: 1px solid var(--border);
}
.code-box {
  background: var(--bg);
  border: 1px solid var(--border);
  padding: 0.75rem;
  border-radius: 0.35rem;
  overflow-x: auto;
  font-size: 0.85rem;
}
.meta { color: var(--muted); font-size: 0.9rem; }
.meta-list { padding-left: 1.25rem; margin: 0.5rem 0; }
`;
}

export function renderConsoleClientJs(): string {
  return `(function () {
  "use strict";
  let bearerToken = "";
  let currentProjectId = "";

  const connectForm = document.getElementById("connect-form");
  const uploadForm = document.getElementById("upload-form");
  const receiptForm = document.getElementById("receipt-form");
  const statusBanner = document.getElementById("status-banner");
  const roleSummary = document.getElementById("role-summary");
  const uploadBtn = document.getElementById("upload-btn");
  const receiptBtn = document.getElementById("receipt-btn");

  function setStatus(text) {
    if (statusBanner) statusBanner.textContent = text;
  }

  function renderTextCell(tr, text) {
    const td = document.createElement("td");
    td.textContent = String(text);
    tr.appendChild(td);
  }

  async function refreshState() {
    if (!bearerToken || !currentProjectId) return;
    const response = await fetch(
      "/v1/projects/" + encodeURIComponent(currentProjectId) + "/ui-state",
      {
        headers: { authorization: "Bearer " + bearerToken },
      },
    );
    const payload = await response.json();
    if (!response.ok) {
      setStatus("Server rejected request: " + (payload.error && payload.error.code ? payload.error.code : response.status));
      return;
    }

    if (roleSummary) {
      roleSummary.textContent =
        "Connected org=" + payload.organizationId + " project=" + payload.projectId + " role=" + payload.actorRole;
    }
    if (uploadBtn) uploadBtn.disabled = !(payload.capabilities && payload.capabilities.canUploadAssets);
    if (receiptBtn) receiptBtn.disabled = !(payload.capabilities && payload.capabilities.canExecuteTasks);

    const setStat = function (id, val) {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val);
    };
    setStat("stat-total", payload.assetCounts.total);
    setStat("stat-available", payload.assetCounts.available);
    setStat("stat-quarantined", payload.assetCounts.quarantined);
    setStat("stat-policies", payload.storedPolicyCount);
    setStat("stat-providers", payload.providers.length);
    setStat("stat-webhooks", payload.webhooks.length);

    const policyBox = document.getElementById("policy-view");
    if (policyBox) {
      policyBox.textContent = payload.effectivePolicy
        ? JSON.stringify(payload.effectivePolicy, null, 2)
        : "No stored organization policy configured for this project.";
    }

    const tbody = document.getElementById("assets-tbody");
    if (tbody) {
      tbody.replaceChildren();
      for (const asset of payload.assets) {
        const tr = document.createElement("tr");
        renderTextCell(tr, asset.id);
        renderTextCell(tr, asset.mediaType);
        renderTextCell(tr, asset.classification);
        renderTextCell(tr, asset.status);
        renderTextCell(tr, asset.currentVersion);
        tbody.appendChild(tr);
      }
    }

    const providerList = document.getElementById("provider-list");
    if (providerList) {
      providerList.replaceChildren();
      for (const p of payload.providers) {
        const li = document.createElement("li");
        li.textContent = "Provider " + p.providerId + " (" + p.region + ") enabled=" + String(p.enabled);
        providerList.appendChild(li);
      }
    }

    const webhookList = document.getElementById("webhook-list");
    if (webhookList) {
      webhookList.replaceChildren();
      for (const w of payload.webhooks) {
        const li = document.createElement("li");
        li.textContent = "Webhook " + w.url + " [" + w.signingSecretPreview + "]";
        webhookList.appendChild(li);
      }
    }
    setStatus("Workspace synchronized cleanly with server policy.");
  }

  if (connectForm) {
    connectForm.addEventListener("submit", function (event) {
      event.preventDefault();
      const projectInput = document.getElementById("project-id");
      const tokenInput = document.getElementById("bearer-token");
      currentProjectId = projectInput && "value" in projectInput ? String(projectInput.value).trim() : "";
      bearerToken = tokenInput && "value" in tokenInput ? String(tokenInput.value).trim() : "";
      void refreshState();
    });
  }

  if (uploadForm) {
    uploadForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (!bearerToken || !currentProjectId) return;
      const cls = document.getElementById("asset-classification");
      const content = document.getElementById("asset-content");
      const classification = cls && "value" in cls ? String(cls.value) : "internal";
      const text = content && "value" in content ? String(content.value) : "";
      const res = await fetch(
        "/v1/projects/" + encodeURIComponent(currentProjectId) + "/assets",
        {
          method: "POST",
          headers: {
            authorization: "Bearer " + bearerToken,
            "content-type": "text/plain",
            "x-glasshouse-classification": classification,
          },
          body: text,
        },
      );
      if (res.ok) {
        if (content && "value" in content) content.value = "";
        await refreshState();
      } else {
        setStatus("Upload failed with status " + String(res.status));
      }
    });
  }

  if (receiptForm) {
    receiptForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (!bearerToken || !currentProjectId) return;
      const taskInput = document.getElementById("receipt-task-id");
      const taskId = taskInput && "value" in taskInput ? String(taskInput.value).trim() : "";
      if (!taskId) return;
      const res = await fetch(
        "/v1/projects/" + encodeURIComponent(currentProjectId) + "/tasks/" + encodeURIComponent(taskId) + "/receipt",
        { headers: { authorization: "Bearer " + bearerToken } },
      );
      const data = await res.json();
      const box = document.getElementById("receipt-view");
      if (box) box.textContent = JSON.stringify(data, null, 2);
    });
  }
})();
`;
}
