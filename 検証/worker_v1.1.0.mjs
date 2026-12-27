// ChatGPT external long-term memory — beginner kit edition.
// Cloudflare Workers + D1. MCP over Streamable HTTP (JSON responses).
// OAuth 2.1 (dynamic client registration + PKCE S256), password-gated /authorize.
// The memory password is the MEMORY_PASSWORD secret set at deploy time;
// it is never stored in the database and never typed into a chat.
// Tables are created automatically on first use, so no SQL step is needed.

const ACCESS_TTL = 24 * 3600;
const REFRESH_TTL = 30 * 24 * 3600;
const CODE_TTL = 600;

// ------------------------------------------------------------ crypto helpers

function bufToHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomUrlSafe(bytes) {
  const raw = crypto.getRandomValues(new Uint8Array(bytes));
  let bin = "";
  for (const b of raw) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomHex(bytes) {
  return bufToHex(crypto.getRandomValues(new Uint8Array(bytes)));
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return bufToHex(digest);
}

function constEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const nowSec = () => Math.floor(Date.now() / 1000);

// ------------------------------------------------------------ password store

async function getConfig(env, k) {
  const row = await env.DB.prepare("SELECT v FROM config WHERE k = ?").bind(k).first();
  return row ? row.v : null;
}

async function setConfig(env, k, v) {
  await env.DB.prepare("INSERT OR REPLACE INTO config(k, v) VALUES(?, ?)").bind(k, v).run();
}

async function passwordIsSet(env) {
  return typeof env.MEMORY_PASSWORD === "string" && env.MEMORY_PASSWORD.length >= 8;
}

async function checkPassword(env, pw) {
  if (!(await passwordIsSet(env)) || typeof pw !== "string") return false;
  // Compare hashes so the comparison is constant-time regardless of length.
  return constEq(await sha256Hex(pw), await sha256Hex(env.MEMORY_PASSWORD));
}

// Simple rate limit for /authorize password attempts.
async function authorizeLocked(env) {
  const raw = await getConfig(env, "auth_lock");
  if (!raw) return false;
  const until = JSON.parse(raw).until || 0;
  return until > nowSec();
}

async function noteAuthFailure(env) {
  const now = nowSec();
  const raw = await getConfig(env, "auth_fails");
  let fails = raw ? JSON.parse(raw) : [];
  fails = fails.filter((t) => t > now - 600);
  fails.push(now);
  await setConfig(env, "auth_fails", JSON.stringify(fails));
  if (fails.length >= 10) {
    await setConfig(env, "auth_lock", JSON.stringify({ until: now + 600 }));
    await setConfig(env, "auth_fails", "[]");
  }
}

async function clearAuthFailures(env) {
  await setConfig(env, "auth_fails", "[]");
  await setConfig(env, "auth_lock", JSON.stringify({ until: 0 }));
}

// ------------------------------------------------------------ tokens

async function issueToken(env, kind, clientId, ttl) {
  const tok = randomUrlSafe(32);
  await env.DB.prepare("INSERT INTO tokens(token_hash, kind, client_id, expires_at) VALUES(?, ?, ?, ?)")
    .bind(await sha256Hex(tok), kind, clientId, nowSec() + ttl)
    .run();
  return tok;
}

async function tokenValid(env, tok, kind) {
  if (!tok) return false;
  const row = await env.DB.prepare("SELECT expires_at FROM tokens WHERE token_hash = ? AND kind = ? AND revoked = 0")
    .bind(await sha256Hex(tok), kind)
    .first();
  return !!row && row.expires_at > nowSec();
}

// ------------------------------------------------------------ MCP tools

async function toolAdd(env, args) {
  const title = capText(args.title, 200);
  const content = capText(args.content, 20000);
  const tags = capText(args.tags, 500);
  if (!title || !content) return [{ error: "title and content are required" }, true];
  const now = nowSec();
  const res = await env.DB.prepare("INSERT INTO memories(title, content, tags, created_at, updated_at) VALUES(?, ?, ?, ?, ?)")
    .bind(title, content, tags, now, now)
    .run();
  return [{ id: res.meta.last_row_id, title, stored: true }, false];
}

async function toolSearch(env, args) {
  const q = capText(args.query, 200);
  let rows;
  if (q) {
    const like = `%${q.replace(/[\\%_]/g, (c) => "\\" + c)}%`;
    rows = (await env.DB.prepare("SELECT * FROM memories WHERE title LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\' OR tags LIKE ? ESCAPE '\\' ORDER BY updated_at DESC LIMIT 50")
      .bind(like, like, like)
      .all()).results;
  } else {
    rows = (await env.DB.prepare("SELECT * FROM memories ORDER BY updated_at DESC LIMIT 50").all()).results;
  }
  return [{
    results: rows.map((r) => ({ id: r.id, title: r.title, content: r.content, tags: r.tags, updated_at: r.updated_at })),
  }, false];
}

async function toolGet(env, args) {
  const mid = validId(args.id);
  if (!mid) return [{ error: "a positive integer id is required" }, true];
  const row = await env.DB.prepare("SELECT * FROM memories WHERE id = ?").bind(mid).first();
  if (!row) return [{ error: `memory ${mid} not found` }, true];
  const hist = (await env.DB.prepare("SELECT old_content, note, changed_at FROM memory_history WHERE memory_id = ? ORDER BY changed_at")
    .bind(mid)
    .all()).results;
  return [{
    id: row.id,
    title: row.title,
    content: row.content,
    tags: row.tags,
    created_at: row.created_at,
    updated_at: row.updated_at,
    previous_versions: hist.map((h) => ({ content: h.old_content, note: h.note, changed_at: h.changed_at })),
  }, false];
}

async function toolUpdate(env, args) {
  const mid = validId(args.id);
  if (!mid) return [{ error: "a positive integer id is required" }, true];
  const content = capText(args.content, 20000);
  const note = capText(args.note, 500);
  if (!content) return [{ error: "content is required" }, true];
  const row = await env.DB.prepare("SELECT * FROM memories WHERE id = ?").bind(mid).first();
  if (!row) return [{ error: `memory ${mid} not found` }, true];
  const now = nowSec();
  await env.DB.prepare("INSERT INTO memory_history(memory_id, old_content, note, changed_at) VALUES(?, ?, ?, ?)")
    .bind(mid, row.content, note, now)
    .run();
  const title = capText(args.title, 200) || row.title;
  await env.DB.prepare("UPDATE memories SET content = ?, title = ?, updated_at = ? WHERE id = ?")
    .bind(content, title, now, mid)
    .run();
  return [{ id: mid, updated: true, previous_version_saved: true }, false];
}

async function toolList(env) {
  const rows = (await env.DB.prepare("SELECT id, title, tags, updated_at FROM memories ORDER BY updated_at DESC LIMIT 50").all()).results;
  return [{ memories: rows }, false];
}

async function toolDelete(env, args) {
  const mid = validId(args.id);
  if (!mid) return [{ error: "a positive integer id is required" }, true];
  const row = await env.DB.prepare("SELECT * FROM memories WHERE id = ?").bind(mid).first();
  if (!row) return [{ error: `memory ${mid} not found` }, true];
  const noteText = capText(args.note, 500);
  const note = noteText ? `削除: ${noteText}` : "削除（本人の明示的な指示による）";
  const now = nowSec();
  await env.DB.prepare("INSERT INTO memory_history(memory_id, old_content, note, changed_at) VALUES(?, ?, ?, ?)")
    .bind(mid, row.content, note, now)
    .run();
  await env.DB.prepare("DELETE FROM memories WHERE id = ?").bind(mid).run();
  return [{ id: mid, deleted: true, restorable_from_history: true, note: "Content was moved to the history, so an administrator can restore it. This is a restorable deletion, not complete erasure." }, false];
}


// ------------------------------------------------------------ input validation

function validId(v) {
  return Number.isInteger(v) && v > 0 ? v : null;
}

function capText(v, max) {
  return typeof v === "string" ? v.trim().slice(0, max) : "";
}

// Complete erasure: removes the memory AND its whole correction history.
// Unlike memory_delete (restorable), nothing is kept. Requires confirm:true,
// which the assistant must only send after the user explicitly confirms
// erasing that specific memory including its history.
async function toolErase(env, args) {
  const mid = validId(args.id);
  if (!mid) return [{ error: "a positive integer id is required" }, true];
  if (args.confirm !== true) {
    return [{ error: "confirmation required: ask the user to explicitly confirm complete erasure (including history), then call again with confirm=true", erased: false }, true];
  }
  const row = await env.DB.prepare("SELECT id FROM memories WHERE id = ?").bind(mid).first();
  const hist = (await env.DB.prepare("SELECT COUNT(*) AS n FROM memory_history WHERE memory_id = ?").bind(mid).all()).results;
  const histCount = hist.length ? hist[0].n : 0;
  if (!row && histCount === 0) return [{ error: `memory ${mid} not found` }, true];
  await env.DB.prepare("DELETE FROM memory_history WHERE memory_id = ?").bind(mid).run();
  await env.DB.prepare("DELETE FROM memories WHERE id = ?").bind(mid).run();
  return [{ id: mid, erased: true, history_rows_erased: histCount, note: "The memory and its entire history were permanently erased from the database." }, false];
}

const TOOLS = [
  {
    name: "memory_search",
    annotations: { readOnlyHint: true },
    description:
      "Search the user's long-term memory store. Use this whenever a question may depend on facts the user previously asked to remember, and at the start of a conversation when prior context might matter. Returns matching memories.",
    inputSchema: {
      type: "object",
      properties: { query: { type: "string", description: "Keyword to search for. Empty string returns all memories." } },
      required: ["query"],
    },
  },
  {
    name: "memory_add",
    description:
      "Store a new durable fact in the user's long-term memory. Use this when the user shares a new lasting fact, preference, or decision and wants it remembered across conversations. Search first to avoid duplicates; correct existing entries with memory_update.",
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string" },
        content: { type: "string" },
        tags: { type: "string", description: "Optional comma-separated tags." },
      },
      required: ["title", "content"],
    },
  },
  {
    name: "memory_get",
    annotations: { readOnlyHint: true },
    description: "Fetch one memory by id, including its previous versions (correction history).",
    inputSchema: { type: "object", properties: { id: { type: "integer" } }, required: ["id"] },
  },
  {
    name: "memory_update",
    description:
      "Correct or replace the content of an existing memory. The previous version is kept in the correction history. Use this instead of memory_add when the user corrects a fact.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "integer" },
        content: { type: "string" },
        title: { type: "string" },
        note: { type: "string", description: "Optional note about why it changed." },
      },
      required: ["id", "content"],
    },
  },
  {
    name: "memory_list",
    annotations: { readOnlyHint: true },
    description: "List all memories (id, title, tags, updated_at) without full content.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "memory_delete",
    description:
      "Delete a memory from the active store. Use ONLY when the user explicitly asks to delete or forget that specific memory. The content is moved to the history, so an administrator can restore it; this is a restorable deletion, not complete erasure.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "integer" },
        note: { type: "string", description: "Optional note about why it is deleted." },
      },
      required: ["id"],
    },
  },
  {
    name: "memory_erase",
    annotations: { destructiveHint: true },
    description:
      "Permanently erase one memory AND its entire correction history from the database. This cannot be undone and nothing is kept, unlike memory_delete which keeps a restorable history. Use ONLY when the user explicitly asks for complete/permanent erasure of that specific memory. Before calling, tell the user the title/content that will be erased and get explicit confirmation, then call with confirm=true.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "integer" },
        confirm: { type: "boolean", description: "Must be true, and only after the user explicitly confirmed complete erasure including history." },
      },
      required: ["id", "confirm"],
    },
  },
];

const TOOL_FUNCS = {
  memory_add: toolAdd,
  memory_search: toolSearch,
  memory_get: toolGet,
  memory_update: toolUpdate,
  memory_list: toolList,
  memory_delete: toolDelete,
  memory_erase: toolErase,
};

async function mcpHandle(env, payload) {
  const method = payload.method || "";
  const id = payload.id;
  if (method === "initialize") {
    const version = (payload.params && payload.params.protocolVersion) || "2025-03-26";
    return [200, {
      jsonrpc: "2.0",
      id,
      result: { protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: "memory-mcp", version: "kit-1.1.0" } },
    }];
  }
  if (method.startsWith("notifications/")) return [202, null];
  if (method === "ping") return [200, { jsonrpc: "2.0", id, result: {} }];
  if (method === "tools/list") return [200, { jsonrpc: "2.0", id, result: { tools: TOOLS } }];
  if (method === "tools/call") {
    const params = payload.params || {};
    const name = params.name;
    const args = params.arguments || {};
    const fn = TOOL_FUNCS[name];
    if (!fn) {
      return [200, {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify({ error: `unknown tool ${name}` }) }], isError: true },
      }];
    }
    const [result, isErr] = await fn(env, args);
    console.log(`TOOLCALL ${name} -> isError=${isErr}`);
    return [200, {
      jsonrpc: "2.0",
      id,
      result: { content: [{ type: "text", text: JSON.stringify(result) }], isError: isErr },
    }];
  }
  return [200, { jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${method}` } }];
}

// ------------------------------------------------------------ HTTP layer

function jsonResp(status, obj, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

function htmlResp(status, html) {
  return new Response(html, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" } });
}

function esc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

async function handleRegister(env, request) {
  let body = {};
  try { body = await request.json(); } catch { body = {}; }
  const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris.slice(0, 10) : [];
  for (const u of redirectUris) {
    let parsed;
    try { parsed = new URL(u); } catch { return jsonResp(400, { error: "invalid_redirect_uri" }); }
    const local = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    if (parsed.protocol !== "https:" && !(local && parsed.protocol === "http:")) {
      return jsonResp(400, { error: "invalid_redirect_uri" });
    }
  }
  const authMethod = body.token_endpoint_auth_method || "client_secret_basic";
  const clientId = "client_" + randomHex(8);
  const secret = authMethod === "none" ? null : randomUrlSafe(24);
  await env.DB.prepare("INSERT INTO clients(client_id, client_secret_hash, redirect_uris, created_at, auth_method) VALUES(?, ?, ?, ?, ?)")
    .bind(clientId, secret ? await sha256Hex(secret) : null, JSON.stringify(redirectUris), nowSec(), authMethod)
    .run();
  const resp = {
    client_id: clientId,
    redirect_uris: redirectUris,
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: authMethod,
  };
  if (secret) resp.client_secret = secret;
  return jsonResp(201, resp);
}

async function getClient(env, clientId) {
  if (!clientId) return null;
  return env.DB.prepare("SELECT * FROM clients WHERE client_id = ?").bind(clientId).first();
}

async function handleAuthorizeForm(env, url) {
  const qs = url.searchParams;
  const clientId = qs.get("client_id") || "";
  const redirectUri = qs.get("redirect_uri") || "";
  const client = await getClient(env, clientId);
  if (!client) return jsonResp(400, { error: "unknown client_id" });
  const allowed = JSON.parse(client.redirect_uris || "[]");
  if (allowed.length && !allowed.includes(redirectUri)) return jsonResp(400, { error: "redirect_uri not registered" });
  if (!qs.get("code_challenge")) return jsonResp(400, { error: "invalid_request", error_description: "code_challenge required (PKCE is mandatory)" });
  if ((qs.get("code_challenge_method") || "S256") !== "S256") return jsonResp(400, { error: "invalid_request", error_description: "only S256 code_challenge_method is supported" });
  const hidden = {
    client_id: clientId,
    redirect_uri: redirectUri,
    state: qs.get("state") || "",
    code_challenge: qs.get("code_challenge") || "",
    code_challenge_method: qs.get("code_challenge_method") || "S256",
    scope: qs.get("scope") || "",
    resource: qs.get("resource") || "",
  };
  const fields = Object.entries(hidden).map(([k, v]) => `<input type="hidden" name="${k}" value="${esc(v)}">`).join("");
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Memory access authorization</title></head>
<body style="font-family:sans-serif;max-width:420px;margin:60px auto;padding:0 16px">
<h2>長期記憶へのアクセス許可</h2>
<p>ChatGPT があなたの長期記憶サーバーへ接続しようとしています。記憶パスワードを入力してください。</p>
<form method="POST" action="/authorize">${fields}
<input type="password" name="password" style="width:100%;padding:10px;font-size:16px" autocomplete="current-password">
<button type="submit" style="margin-top:12px;padding:10px 20px;font-size:16px">許可する</button>
</form></body></html>`;
  return htmlResp(200, html);
}

async function handleAuthorizeSubmit(env, request) {
  const form = await request.formData();
  const get = (k) => (form.get(k) || "").toString();
  if (await authorizeLocked(env)) {
    return htmlResp(429, "<!DOCTYPE html><html><body style='font-family:sans-serif'>Too many failed attempts. Try again in 10 minutes.</body></html>");
  }
  const pw = get("password");
  if (!(await passwordIsSet(env)) || !(await checkPassword(env, pw))) {
    await noteAuthFailure(env);
    return htmlResp(401, "<!DOCTYPE html><html><body style='font-family:sans-serif'>Password incorrect. <a href='javascript:history.back()'>Back</a></body></html>");
  }
  const clientId = get("client_id");
  const redirectUri = get("redirect_uri");
  const client = await getClient(env, clientId);
  if (!client) return jsonResp(400, { error: "unknown client_id" });
  const allowed = JSON.parse(client.redirect_uris || "[]");
  if (!redirectUri || (allowed.length && !allowed.includes(redirectUri))) return jsonResp(400, { error: "redirect_uri not registered" });
  if (!get("code_challenge")) return jsonResp(400, { error: "invalid_request", error_description: "code_challenge required (PKCE is mandatory)" });
  await clearAuthFailures(env);
  const state = get("state");
  const challenge = get("code_challenge");
  const code = randomUrlSafe(24);
  await env.DB.prepare("INSERT INTO codes(code, client_id, redirect_uri, code_challenge, expires_at) VALUES(?, ?, ?, ?, ?)")
    .bind(await sha256Hex(code), clientId, redirectUri, challenge, nowSec() + CODE_TTL)
    .run();
  const q = new URLSearchParams({ code });
  if (state) q.set("state", state);
  const loc = redirectUri + (redirectUri.includes("?") ? "&" : "?") + q.toString();
  return new Response(null, { status: 302, headers: { Location: loc } });
}

async function handleToken(env, request) {
  const form = await request.formData();
  const get = (k) => (form.get(k) || "").toString();
  const grant = get("grant_type");
  let clientId = get("client_id");
  let clientSecret = get("client_secret");
  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("Basic ")) {
    try {
      const decoded = atob(auth.slice(6));
      const idx = decoded.indexOf(":");
      const cid = decodeURIComponent(decoded.slice(0, idx));
      const csec = decodeURIComponent(decoded.slice(idx + 1));
      if (!clientId) clientId = cid;
      if (!clientSecret) clientSecret = csec;
    } catch { /* ignore */ }
  }
  const client = await getClient(env, clientId);
  if (client && client.auth_method !== "none" && client.client_secret_hash) {
    if (!clientSecret || !constEq(await sha256Hex(clientSecret), client.client_secret_hash)) {
      return jsonResp(401, { error: "invalid_client" });
    }
  }
  if (grant === "authorization_code") {
    const code = get("code");
    const verifier = get("code_verifier");
    const redirectUri = get("redirect_uri");
    const row = await env.DB.prepare("SELECT * FROM codes WHERE code = ?").bind(await sha256Hex(code)).first();
    if (!row || row.used || row.expires_at < nowSec()) return jsonResp(400, { error: "invalid_grant" });
    if (row.client_id && row.client_id !== clientId) return jsonResp(400, { error: "invalid_grant", error_description: "client mismatch" });
    if (!row.code_challenge) return jsonResp(400, { error: "invalid_grant", error_description: "PKCE required" });
    if (row.redirect_uri && redirectUri && row.redirect_uri !== redirectUri) {
      return jsonResp(400, { error: "invalid_grant", error_description: "redirect_uri mismatch" });
    }
    if (row.code_challenge) {
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
      let bin = "";
      for (const b of new Uint8Array(digest)) bin += String.fromCharCode(b);
      const computed = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      if (!constEq(computed, row.code_challenge)) {
        return jsonResp(400, { error: "invalid_grant", error_description: "PKCE mismatch" });
      }
    }
    await env.DB.prepare("UPDATE codes SET used = 1 WHERE code = ?").bind(await sha256Hex(code)).run();
    const access = await issueToken(env, "access", clientId, ACCESS_TTL);
    const refresh = await issueToken(env, "refresh", clientId, REFRESH_TTL);
    return jsonResp(200, { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL, refresh_token: refresh, scope: "memory" });
  }
  if (grant === "refresh_token") {
    const rt = get("refresh_token");
    const trow = rt ? await env.DB.prepare("SELECT client_id, expires_at, revoked FROM tokens WHERE token_hash = ? AND kind = 'refresh'").bind(await sha256Hex(rt)).first() : null;
    if (!trow || trow.revoked || trow.expires_at < nowSec()) return jsonResp(400, { error: "invalid_grant" });
    if (trow.client_id && trow.client_id !== clientId) return jsonResp(400, { error: "invalid_grant", error_description: "client mismatch" });
    await env.DB.prepare("UPDATE tokens SET revoked = 1 WHERE token_hash = ?").bind(await sha256Hex(rt)).run();
    const access = await issueToken(env, "access", clientId, ACCESS_TTL);
    const refresh = await issueToken(env, "refresh", clientId, REFRESH_TTL);
    return jsonResp(200, { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL, refresh_token: refresh, scope: "memory" });
  }
  return jsonResp(400, { error: "unsupported_grant_type" });
}

// ---- MCP endpoint ----

async function handleMcp(env, request, BASE) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!(await tokenValid(env, token, "access"))) {
    const meta = `${BASE}/.well-known/oauth-protected-resource`;
    return jsonResp(401, { error: "unauthorized" }, { "WWW-Authenticate": `Bearer resource_metadata="${meta}", scope="memory"` });
  }
  let payload = {};
  try { payload = await request.json(); } catch { payload = {}; }
  const [status, obj] = await mcpHandle(env, payload);
  if (obj === null) return new Response(null, { status: 202 });
  return jsonResp(status, obj);
}


// ---- schema (auto-created; beginners never run SQL) ----

let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  const stmts = [
    "CREATE TABLE IF NOT EXISTS config (k TEXT PRIMARY KEY, v TEXT)",
    "CREATE TABLE IF NOT EXISTS clients (client_id TEXT PRIMARY KEY, client_secret_hash TEXT, redirect_uris TEXT, created_at INTEGER, auth_method TEXT)",
    "CREATE TABLE IF NOT EXISTS codes (code TEXT PRIMARY KEY, client_id TEXT, redirect_uri TEXT, code_challenge TEXT, expires_at INTEGER, used INTEGER DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS tokens (token_hash TEXT PRIMARY KEY, kind TEXT, client_id TEXT, expires_at INTEGER, revoked INTEGER DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS memories (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, content TEXT, tags TEXT DEFAULT '', created_at INTEGER, updated_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS memory_history (id INTEGER PRIMARY KEY AUTOINCREMENT, memory_id INTEGER, old_content TEXT, note TEXT, changed_at INTEGER)",
  ];
  for (const sql of stmts) await env.DB.prepare(sql).run();
  schemaReady = true;
}

async function handleRoot(env, BASE) {
  const ok = await passwordIsSet(env);
  const html = `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>長期記憶サーバー</title></head>
<body style="font-family:sans-serif;max-width:560px;margin:60px auto;padding:0 16px;line-height:1.8">
<h2>あなたの長期記憶サーバー</h2>
<p>${ok ? "✅ 準備できています。" : "⚠️ 記憶パスワード（MEMORY_PASSWORD）が未設定か、8文字未満です。Cloudflareの画面で設定し直してください。"}</p>
<p>ChatGPTに登録するURLは次のとおりです（末尾の <code>/mcp</code> まで含めてコピーしてください）。</p>
<p style="background:#f4f4f4;padding:12px;border-radius:8px;word-break:break-all"><code>${BASE}/mcp</code></p>
<p>このページ自体に記憶の中身は表示されません。記憶の読み書きには、あなたが決めた記憶パスワードによる許可が必要です。</p>
</body></html>`;
  return htmlResp(200, html);
}

// ---- router ----

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const BASE = url.origin;
    const path = url.pathname;
    try {
      await ensureSchema(env);
      if (request.method === "GET") {
        if (path === "/") return handleRoot(env, BASE);
        if (path === "/.well-known/oauth-protected-resource") {
          return jsonResp(200, { resource: `${BASE}/mcp`, authorization_servers: [BASE], bearer_methods_supported: ["header"] });
        }
        if (path === "/.well-known/oauth-authorization-server") {
          return jsonResp(200, {
            issuer: BASE,
            authorization_endpoint: `${BASE}/authorize`,
            token_endpoint: `${BASE}/token`,
            registration_endpoint: `${BASE}/register`,
            response_types_supported: ["code"],
            grant_types_supported: ["authorization_code", "refresh_token"],
            code_challenge_methods_supported: ["S256"],
            token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
            scopes_supported: ["memory"],
          });
        }
        if (path === "/authorize") return handleAuthorizeForm(env, url);
        if (path === "/health") return jsonResp(200, { ok: true, password_set: await passwordIsSet(env) });
        if (path === "/mcp") return jsonResp(405, { error: "method not allowed" });
        return jsonResp(404, { error: "not found" });
      }
      if (request.method === "POST") {
        if (path === "/register") return handleRegister(env, request);
        if (path === "/authorize") return handleAuthorizeSubmit(env, request);
        if (path === "/token") return handleToken(env, request);
        if (path === "/mcp") return handleMcp(env, request, BASE);
        return jsonResp(404, { error: "not found" });
      }
      return jsonResp(405, { error: "method not allowed" });
    } catch (e) {
      console.log("ERROR", path, e && e.stack ? e.stack : String(e));
      return jsonResp(500, { error: "internal error" });
    }
  },
};
