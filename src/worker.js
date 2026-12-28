// ChatGPT external long-term memory — beginner kit edition.
// Cloudflare Workers + D1. MCP over Streamable HTTP (JSON responses).
// OAuth 2.1 (dynamic client registration + PKCE S256), password-gated /authorize.
// The memory password is the MEMORY_PASSWORD secret set at deploy time.
// The password itself is never stored in the database and never typed into a
// chat. A salted one-way fingerprint (PBKDF2) is stored to notice a change.
// Tables are created automatically on first use, so no SQL step is needed.

const ACCESS_TTL = 24 * 3600;
const REFRESH_TTL = 30 * 24 * 3600;
const CODE_TTL = 600;
const PENDING_TTL = 24 * 3600; // registered but never approved by the owner
const PENDING_MAX = 100;
// The value shipped in .dev.vars.example is public, so it must never work.
const SAMPLE_PASSWORD = "change-me-to-your-own-password";
// Only ChatGPT's documented callbacks may receive an authorization code.
// https://developers.openai.com/apps-sdk/build/auth
// The raw string must match exactly: no other path, port, query, fragment,
// user info, percent-encoding or trailing slash is accepted.
const CALLBACK_STABLE = "https://chatgpt.com/connector_platform_oauth_redirect";
const CALLBACK_BY_ID = /^https:\/\/chatgpt\.com\/connector\/oauth\/[A-Za-z0-9_-]{1,128}$/;

function redirectAllowed(u) {
  return typeof u === "string" && !/[\r\n]/.test(u) && (u === CALLBACK_STABLE || CALLBACK_BY_ID.test(u));
}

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

async function sha256Url(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  let bin = "";
  for (const b of new Uint8Array(digest)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const nowSec = () => Math.floor(Date.now() / 1000);

// ------------------------------------------------------------ password store

async function getConfig(env, k) {
  const row = await env.DB.prepare("SELECT v FROM config WHERE k = ?").bind(k).first();
  return row ? row.v : null;
}

async function passwordIsSet(env) {
  return typeof env.MEMORY_PASSWORD === "string" && env.MEMORY_PASSWORD.length >= 8 && env.MEMORY_PASSWORD !== SAMPLE_PASSWORD;
}

async function checkPassword(env, pw) {
  if (!(await passwordIsSet(env)) || typeof pw !== "string") return false;
  // Compare hashes so the comparison is constant-time regardless of length.
  return constEq(await sha256Hex(pw), await sha256Hex(env.MEMORY_PASSWORD));
}

// Rate limit for /authorize password attempts: 10 per 10 minutes.
// The slot is taken in one statement BEFORE the password is checked, so
// parallel guesses cannot slip past the limit.
async function takeAttempt(env) {
  const now = nowSec();
  await env.DB.prepare("DELETE FROM auth_attempts WHERE at <= ?").bind(now - 600).run();
  const res = await env.DB.prepare("INSERT INTO auth_attempts(at) SELECT ? WHERE (SELECT COUNT(*) FROM auth_attempts) < 10").bind(now).run();
  return res.meta.changes === 1;
}

// ------------------------------------------------------------ generations

// Every authorization code and token belongs to a generation. A new generation
// starts whenever MEMORY_PASSWORD differs from the one last seen, and older
// generations never come back, even if the old password is set again.
let fpCache = { key: "", fp: "" };

async function passwordFingerprint(env) {
  if (!(await passwordIsSet(env))) return "unset";
  // Read first: normal use must not write, so reading and erasing do not
  // depend on writes being accepted when the database is full.
  let salt = await getConfig(env, "gen_salt");
  if (!salt) {
    await env.DB.prepare("INSERT OR IGNORE INTO config(k, v) VALUES('gen_salt', ?)").bind(randomHex(32)).run();
    salt = await getConfig(env, "gen_salt");
  }
  const key = `${salt}\n${env.MEMORY_PASSWORD}`;
  if (fpCache.key === key) return fpCache.fp;
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", enc.encode(env.MEMORY_PASSWORD), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 10000 }, base, 256);
  fpCache = { key, fp: bufToHex(bits) };
  return fpCache.fp;
}

// Raised by one whenever a release fixes the authentication code in a way that
// older code must not bypass. The highest level ever recorded is kept, and
// code below it is refused even when its password is the current one.
const AUTH_LEVEL = 1;
// Part of every statement that starts or serves an authenticated operation, so
// the level is compared with what is recorded at that moment, not with an
// earlier read. A request already running in older code is refused too.
const LEVEL_OK = "COALESCE((SELECT CAST(v AS INTEGER) FROM config WHERE k = 'auth_level'), 0) <= " + AUTH_LEVEL;
const LATEST_GEN = "SELECT id, fp, version_id, version_ts_ms, (SELECT CAST(v AS INTEGER) FROM config WHERE k = 'auth_level') AS auth_level FROM auth_generations_v2 ORDER BY id DESC LIMIT 1";
const MAX_GEN = "(SELECT MAX(id) FROM auth_generations_v2)";

// v1.2.7: which instance may act is decided by the Worker version creation
// time (version_metadata), not by the password fingerprint alone. An older
// version that still reaches the same D1 (rollback, version URL, gradual
// deployment, a copied Worker) must not advance the generation or delete the
// current connection, and is refused unless its password is the current one.
// Only a strictly newer version may start a new generation (password changed)
// or take over the current one (same password redeployed). Missing/invalid
// metadata, or the same timestamp with a different version id, are refused on
// the safe side. The comparison, the generation update and
// the deletion of old codes/tokens happen in one D1 batch (transaction),
// so a delayed request from an old version cannot slip in between.
function versionMeta(env) {
  const m = env.CF_VERSION_METADATA;
  if (!m || typeof m.id !== "string" || !m.id || m.id.length > 128) return null;
  const ts = typeof m.timestamp === "string" ? Date.parse(m.timestamp) : NaN;
  if (!Number.isFinite(ts) || ts <= 0 || ts > Date.now() + 24 * 3600 * 1000) return null;
  return { id: m.id, tsMs: ts };
}

async function latestGen(env) {
  return env.DB.prepare(LATEST_GEN).first();
}

// True while `gen` is still the newest generation. Checked again right
// before and after a memory operation, and built into the write statements,
// so work that started under an old generation is refused once a newer
// version has taken over.
async function genStillCurrent(env, gen) {
  if (gen === null || gen === undefined) return false;
  const row = await env.DB.prepare("SELECT 1 AS ok WHERE " + GEN_GUARD).bind(gen).first();
  return !!row;
}
const GEN_GUARD = "(EXISTS (SELECT 1 FROM auth_generations_v2 WHERE id = ? AND id = " + MAX_GEN + ") AND " + LEVEL_OK + ")";

// Decides what this instance may do. Returns { gen, state, here, recorded }.
// - gen: the current generation id, or null when this instance must not act.
// - state:
//   "current"  the recorded version is this very version. Only this state may
//              be reported as "the change is complete".
//   "older"    another, newer version is recorded, but the password is the
//              same and the code is not below the recorded level (code-only
//              rollback, or a newer version was opened but not deployed). It
//              keeps serving and never writes to the generation.
//   "unsaved"  this version is newer than the recorded one but could not be
//              recorded. Requests that match the current generation go on; no
//              new connection is approved until a later request records it.
//   "unset" / "metadata" / "refused" / "code": gen is null.
// - here / recorded: the version seen here and the one recorded in the database.
async function genState(env) {
  const meta = versionMeta(env);
  let row = null;
  const answer = (state, gen = null) => ({ gen, state, here: meta, recorded: row ? { id: row.version_id, tsMs: row.version_ts_ms } : null });
  if (!meta) return answer((await passwordIsSet(env)) ? "metadata" : "unset");
  const fp = await passwordFingerprint(env);
  row = await latestGen(env);
  if (row && row.auth_level > AUTH_LEVEL) return answer("code");
  // The read above only decides whether there is anything to record. What is
  // written is decided inside the transaction, against the row that is current
  // at that moment, because another version may have come in between.
  for (let i = 0; i < 2 && (!row || meta.tsMs > row.version_ts_ms); i++) {
    try {
      await recordVersion(env, meta, fp);
    } catch (e) {
      // Not saved (for example, writes are refused). Tried twice here, then
      // again on the next request. Until then, go by what is recorded.
      console.log("GENERATION NOT SAVED", String(e && e.message));
    }
    row = await latestGen(env);
  }
  if (fp === "unset") return answer("unset");
  if (!row) return answer("unsaved");
  if (row.auth_level > AUTH_LEVEL) return answer("code");
  const newer = meta.tsMs > row.version_ts_ms;
  if (row.fp !== fp) return answer(newer ? "unsaved" : "refused");
  if (newer) return answer("unsaved", row.id);
  if (meta.tsMs < row.version_ts_ms) return answer("older", row.id);
  // Same time but another version: refuse, the order cannot be known.
  return meta.id === row.version_id ? answer("current", row.id) : answer("refused");
}

// One transaction. Every condition looks at the database as it is inside it:
// 1. same password as the current generation: take over the row only, so codes
//    and tokens stay valid;
// 2. otherwise (first version ever, or another password including unset):
//    start a new generation, only while all recorded versions are older;
// 3. cut the codes and tokens of earlier generations;
// 4. raise the recorded level. It is never lowered.
// Code below the recorded level changes nothing.
function recordVersion(env, meta, fp) {
  const isMine = "EXISTS (SELECT 1 FROM auth_generations_v2 WHERE version_id = ? AND version_ts_ms = ? AND fp = ? AND id = " + MAX_GEN + ") AND " + LEVEL_OK;
  const mine = [meta.id, meta.tsMs, fp];
  return env.DB.batch([
    env.DB.prepare("UPDATE auth_generations_v2 SET version_id = ?, version_ts_ms = ? WHERE id = " + MAX_GEN + " AND version_ts_ms < ? AND fp = ? AND " + LEVEL_OK)
      .bind(meta.id, meta.tsMs, meta.tsMs, fp),
    env.DB.prepare("INSERT INTO auth_generations_v2(fp, version_id, version_ts_ms, created_at) SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM auth_generations_v2 WHERE version_ts_ms >= ? OR (id = " + MAX_GEN + " AND fp = ?)) AND " + LEVEL_OK)
      .bind(fp, meta.id, meta.tsMs, nowSec(), meta.tsMs, fp),
    env.DB.prepare("DELETE FROM oauth_codes_v2 WHERE gen < " + MAX_GEN + " AND " + isMine).bind(...mine),
    env.DB.prepare("DELETE FROM oauth_tokens_v2 WHERE gen < " + MAX_GEN + " AND " + isMine).bind(...mine),
    env.DB.prepare("INSERT INTO config(k, v) SELECT 'auth_level', ? WHERE " + isMine + " ON CONFLICT(k) DO UPDATE SET v = excluded.v WHERE CAST(config.v AS INTEGER) < CAST(excluded.v AS INTEGER)")
      .bind(String(AUTH_LEVEL), ...mine),
  ]);
}

async function currentGen(env) {
  return (await genState(env)).gen;
}

// ------------------------------------------------------------ tokens

async function tokenValid(env, tok, kind) {
  if (!tok) return false;
  const gen = await currentGen(env);
  if (gen === null) return false;
  const row = await env.DB.prepare("SELECT 1 AS ok FROM oauth_tokens_v2 WHERE token_hash = ? AND kind = ? AND gen = ? AND gen = " + MAX_GEN + " AND " + LEVEL_OK + " AND revoked = 0 AND expires_at > ?")
    .bind(await sha256Hex(tok), kind, gen, nowSec())
    .first();
  return !!row;
}

// Spends a code or a refresh token exactly once and issues the new pair in the
// same transaction. `spend` marks its row with `mark`; the new tokens are only
// inserted when that mark is really there. Parallel requests get null.
async function spendAndIssue(env, spend, markedSql, markedBinds, clientId, gen) {
  const now = nowSec();
  const access = randomUrlSafe(32);
  const refresh = randomUrlSafe(32);
  const insert = "INSERT INTO oauth_tokens_v2(token_hash, kind, client_id, expires_at, gen) SELECT ?, ?, ?, ?, ? WHERE EXISTS (" + markedSql + ")";
  const res = await env.DB.batch([
    spend,
    env.DB.prepare(insert).bind(await sha256Hex(access), "access", clientId, now + ACCESS_TTL, gen, ...markedBinds),
    env.DB.prepare(insert).bind(await sha256Hex(refresh), "refresh", clientId, now + REFRESH_TTL, gen, ...markedBinds),
    env.DB.prepare("DELETE FROM oauth_codes_v2 WHERE expires_at <= ?").bind(now - 3600),
    env.DB.prepare("DELETE FROM oauth_tokens_v2 WHERE expires_at <= ?").bind(now - 3600),
  ]);
  if (res[0].meta.changes !== 1) return null;
  return { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL, refresh_token: refresh, scope: "memory" };
}

// ------------------------------------------------------------ MCP tools

// Never cut a memory silently: too long input is refused so nothing is lost.
const LIMITS = { title: 200, content: 20000, tags: 500 };
function tooLong(args) {
  for (const [k, max] of Object.entries(LIMITS)) {
    if (typeof args[k] === "string" && args[k].trim().length > max) {
      return [{ error: `${k} is too long (${args[k].trim().length} characters, limit ${max}). Nothing was saved. Shorten it or split it into several memories.`, stored: false }, true];
    }
  }
  return null;
}

async function toolAdd(env, args, gen) {
  const long = tooLong(args);
  if (long) return long;
  const title = capText(args.title, 200);
  const content = capText(args.content, 20000);
  const tags = capText(args.tags, 500);
  if (!title || !content) return [{ error: "title and content are required" }, true];
  const now = nowSec();
  const res = await env.DB.prepare("INSERT INTO memories(title, content, tags, created_at, updated_at) SELECT ?, ?, ?, ?, ? WHERE " + GEN_GUARD)
    .bind(title, content, tags, now, now, gen)
    .run();
  if (!res.meta.changes) return [{ error: "generation changed; nothing was saved", stored: false }, true];
  return [{ id: res.meta.last_row_id, title, stored: true }, false];
}

const SEARCH_MAX_CHARS = 200;
const SEARCH_MAX_WORDS = 8;

async function toolSearch(env, args) {
  // Too much input is refused with advice, never cut silently.
  const query = typeof args.query === "string" ? args.query.trim() : "";
  const words = [...new Set(query.split(/[\s\u3000,、。・]+/).filter(Boolean))];
  if (query.length > SEARCH_MAX_CHARS || words.length > SEARCH_MAX_WORDS) {
    return [{ error: `the search query is too long (${query.length} characters, ${words.length} words; limit ${SEARCH_MAX_CHARS} characters and ${SEARCH_MAX_WORDS} words). Nothing was searched, so do not say that nothing is stored. Search again with a few short keywords.`, searched: false }, true];
  }
  // instr() instead of LIKE: D1 rejects LIKE patterns over 50 bytes, which is
  // only 16 Japanese characters. lower() keeps A-Z and a-z equal, as LIKE did.
  const hit = "(instr(lower(title), lower(?)) > 0 OR instr(lower(content), lower(?)) > 0 OR instr(lower(tags), lower(?)) > 0)";
  const offset = Number.isInteger(args.offset) && args.offset > 0 ? args.offset : 0;
  const total = (await env.DB.prepare("SELECT COUNT(*) AS n FROM memories").first()).n;
  let rows;
  let matches = total;
  if (words.length) {
    const binds = words.flatMap((w) => [w, w, w]);
    const score = words.map(() => `(CASE WHEN ${hit} THEN 1 ELSE 0 END)`).join(" + ");
    matches = (await env.DB.prepare(`SELECT COUNT(*) AS n FROM memories WHERE ${words.map(() => hit).join(" OR ")}`).bind(...binds).first()).n;
    rows = (await env.DB.prepare(`SELECT * FROM (SELECT *, ${score} AS score FROM memories) WHERE score > 0 ORDER BY score DESC, updated_at DESC, id DESC LIMIT 50 OFFSET ?`)
      .bind(...binds, offset)
      .all()).results;
  } else {
    rows = (await env.DB.prepare("SELECT * FROM memories ORDER BY updated_at DESC, id DESC LIMIT 50 OFFSET ?").bind(offset).all()).results;
  }
  const next = offset + rows.length;
  const out = {
    results: rows.map((r) => ({ id: r.id, title: r.title, content: r.content, tags: r.tags, updated_at: r.updated_at })),
    total_matches: matches,
    next_offset: rows.length && next < matches ? next : null,
    total_memories: total,
  };
  if (!matches && total) out.hint = "No match. Try shorter keywords or synonyms, or call memory_list before saying nothing is stored.";
  return [out, false];
}

async function toolGet(env, args) {
  const mid = validId(args.id);
  if (!mid) return [{ error: "a positive integer id is required" }, true];
  const row = await env.DB.prepare("SELECT * FROM memories WHERE id = ?").bind(mid).first();
  if (!row) return [{ error: `memory ${mid} not found` }, true];
  const hist = (await env.DB.prepare("SELECT old_content, note, changed_at FROM memory_history WHERE memory_id = ? ORDER BY changed_at")
    .bind(mid)
    .all()).results;
  // Not named "content": ChatGPT has shown results with a top-level "content"
  // field as an empty object.
  return [{
    id: row.id,
    title: row.title,
    memory_content: row.content,
    tags: row.tags,
    created_at: row.created_at,
    updated_at: row.updated_at,
    previous_versions: hist.map((h) => ({ content: h.old_content, note: h.note, changed_at: h.changed_at })),
  }, false];
}

async function toolUpdate(env, args, gen) {
  const mid = validId(args.id);
  if (!mid) return [{ error: "a positive integer id is required" }, true];
  const long = tooLong(args);
  if (long) return long;
  const content = capText(args.content, 20000);
  const note = capText(args.note, 500);
  if (!content) return [{ error: "content is required" }, true];
  const now = nowSec();
  // One transaction: the old content is always kept, or nothing changes.
  const res = await env.DB.batch([
    env.DB.prepare("INSERT INTO memory_history(memory_id, old_content, note, changed_at) SELECT id, content, ?, ? FROM memories WHERE id = ? AND " + GEN_GUARD).bind(note, now, mid, gen),
    env.DB.prepare("UPDATE memories SET content = ?, title = COALESCE(NULLIF(?, ''), title), updated_at = ? WHERE id = ? AND " + GEN_GUARD).bind(content, capText(args.title, 200), now, mid, gen),
  ]);
  if (!res[1].meta.changes) return [{ error: `memory ${mid} not found` }, true];
  return [{ id: mid, updated: true, previous_version_saved: true }, false];
}

async function toolList(env, args) {
  const offset = Number.isInteger(args.offset) && args.offset > 0 ? args.offset : 0;
  const total = (await env.DB.prepare("SELECT COUNT(*) AS n FROM memories").first()).n;
  const rows = (await env.DB.prepare("SELECT id, title, tags, updated_at FROM memories ORDER BY updated_at DESC, id DESC LIMIT 50 OFFSET ?").bind(offset).all()).results;
  const next = offset + rows.length;
  return [{ memories: rows, total_memories: total, next_offset: rows.length && next < total ? next : null }, false];
}

async function toolDelete(env, args, gen) {
  const mid = validId(args.id);
  if (!mid) return [{ error: "a positive integer id is required" }, true];
  const noteText = capText(args.note, 500);
  const note = noteText ? `削除: ${noteText}` : "削除（本人の明示的な指示による）";
  const res = await env.DB.batch([
    env.DB.prepare("INSERT INTO memory_history(memory_id, old_content, note, changed_at) SELECT id, content, ?, ? FROM memories WHERE id = ? AND " + GEN_GUARD).bind(note, nowSec(), mid, gen),
    env.DB.prepare("DELETE FROM memories WHERE id = ? AND " + GEN_GUARD).bind(mid, gen),
  ]);
  if (!res[1].meta.changes) return [{ error: `memory ${mid} not found` }, true];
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
async function toolErase(env, args, gen) {
  const mid = validId(args.id);
  if (!mid) return [{ error: "a positive integer id is required" }, true];
  if (args.confirm !== true) {
    return [{ error: "confirmation required: ask the user to explicitly confirm complete erasure (including history), then call again with confirm=true", erased: false }, true];
  }
  const res = await env.DB.batch([
    env.DB.prepare("DELETE FROM memory_history WHERE memory_id = ? AND " + GEN_GUARD).bind(mid, gen),
    env.DB.prepare("DELETE FROM memories WHERE id = ? AND " + GEN_GUARD).bind(mid, gen),
  ]);
  const histCount = res[0].meta.changes;
  if (!res[1].meta.changes && !histCount) return [{ error: `memory ${mid} not found` }, true];
  return [{ id: mid, erased: true, history_rows_erased: histCount, note: "The memory and its entire history were erased from the database. Tell the user what this does not erase: the ChatGPT conversations where it was mentioned, ChatGPT's own memory, copies elsewhere (including other entries here), and Cloudflare's automatic backup (7 days on the free plan, 30 days on the paid plan)." }, false];
}

const TOOLS = [
  {
    name: "memory_search",
    annotations: { readOnlyHint: true },
    description:
      "Search the user's long-term memory store. Use this whenever a question may depend on facts the user previously asked to remember, and at the start of a conversation when prior context might matter. Returns up to 50 matching memories, total_matches, and next_offset when more remain. If next_offset is not null, call again with the same query and that offset before saying the results are complete.",
    inputSchema: {
      type: "object",
      properties: { query: { type: "string", description: "One or more short keywords separated by spaces; synonyms help. Up to 200 characters and 8 words. An empty string returns the most recent memories." }, offset: { type: "integer", description: "Start position, from next_offset." } },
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
    description: "List memories (id, title, tags, updated_at) without full content, 50 at a time. Pass next_offset as offset to read the rest.",
    inputSchema: { type: "object", properties: { offset: { type: "integer", description: "Start position, from next_offset." } } },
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

async function mcpHandle(env, payload, gen) {
  const method = payload.method || "";
  const id = payload.id;
  if (method === "initialize") {
    const version = (payload.params && payload.params.protocolVersion) || "2025-03-26";
    return [200, {
      jsonrpc: "2.0",
      id,
      result: { protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: "memory-mcp", version: "kit-1.2.7" } },
    }];
  }
  if (method.startsWith("notifications/")) return [202, null];
  if (method === "ping") return [200, { jsonrpc: "2.0", id, result: {} }];
  if (method === "tools/list") return [200, { jsonrpc: "2.0", id, result: { tools: TOOLS } }];
  if (method === "tools/call") {
    const params = payload.params || {};
    const name = params.name;
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    const fn = Object.hasOwn(TOOL_FUNCS, name) ? TOOL_FUNCS[name] : null;
    if (!fn) {
      return [200, {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify({ error: `unknown tool ${name}` }) }], isError: true },
      }];
    }
    if (!(await genStillCurrent(env, gen))) {
      return [200, { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify({ error: "generation changed; refused" }) }], isError: true } }];
    }
    const [result, isErr] = await fn(env, args, gen);
    if (!(await genStillCurrent(env, gen))) {
      return [200, { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify({ error: "generation changed; result discarded" }) }], isError: true } }];
    }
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
  return new Response(html, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://chatgpt.com; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" } });
}

function esc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

async function handleRegister(env, request) {
  let body = {};
  try { body = await request.json(); } catch { body = {}; }
  if (!body || typeof body !== "object") body = {};
  const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
  if (!redirectUris.length || redirectUris.length > 10 || !redirectUris.every(redirectAllowed)) {
    return jsonResp(400, { error: "invalid_redirect_uri" });
  }
  const authMethod = body.token_endpoint_auth_method || "client_secret_basic";
  if (!["none", "client_secret_post", "client_secret_basic"].includes(authMethod)) {
    return jsonResp(400, { error: "invalid_client_metadata" });
  }
  const clientId = "client_" + randomHex(16);
  const secret = authMethod === "none" ? null : randomUrlSafe(24);
  const now = nowSec();
  const stale = "SELECT client_id FROM pending_clients WHERE at <= ? OR (at <= ? AND (SELECT COUNT(*) FROM pending_clients) >= ?)";
  const old = [now - PENDING_TTL, now - 3600, PENDING_MAX];
  // Registration needs no password, so strangers can call it. Clients that the
  // owner never approved are capped and removed. Approved clients are kept.
  const res = await env.DB.batch([
    env.DB.prepare(`DELETE FROM clients WHERE client_id IN (${stale})`).bind(...old),
    env.DB.prepare(`DELETE FROM pending_clients WHERE client_id IN (${stale})`).bind(...old),
    env.DB.prepare("INSERT INTO pending_clients(client_id, at) SELECT ?, ? WHERE (SELECT COUNT(*) FROM pending_clients) < ?").bind(clientId, now, PENDING_MAX),
    env.DB.prepare("INSERT INTO clients(client_id, client_secret_hash, redirect_uris, created_at, auth_method) SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM pending_clients WHERE client_id = ?)")
      .bind(clientId, secret ? await sha256Hex(secret) : null, JSON.stringify(redirectUris), now, authMethod, clientId),
  ]);
  if (res[3].meta.changes !== 1) return jsonResp(429, { error: "temporarily_unavailable", error_description: "too many unapproved registrations; try again in an hour" }, { "Retry-After": "3600" });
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

// Checks shared by the form and its submission. Returns an error, or null.
async function authorizeProblem(env, get) {
  const client = await getClient(env, get("client_id"));
  if (!client) return { error: "unknown client_id" };
  const redirectUri = get("redirect_uri");
  if (!redirectAllowed(redirectUri) || !JSON.parse(client.redirect_uris || "[]").includes(redirectUri)) return { error: "redirect_uri not registered" };
  if (get("response_type") !== "code") return { error: "unsupported_response_type" };
  if (get("code_challenge_method") !== "S256") return { error: "invalid_request", error_description: "code_challenge_method=S256 is required" };
  if (!/^[A-Za-z0-9_-]{43}$/.test(get("code_challenge"))) return { error: "invalid_request", error_description: "a valid S256 code_challenge is required" };
  return null;
}

async function handleAuthorizeForm(env, url) {
  const qs = url.searchParams;
  const problem = await authorizeProblem(env, (k) => qs.get(k) || "");
  if (problem) return jsonResp(400, problem);
  const clientId = qs.get("client_id");
  const redirectUri = qs.get("redirect_uri");
  const hidden = {
    client_id: clientId,
    redirect_uri: redirectUri,
    state: qs.get("state") || "",
    code_challenge: qs.get("code_challenge") || "",
    code_challenge_method: "S256",
    response_type: "code",
    scope: qs.get("scope") || "",
    resource: qs.get("resource") || "",
  };
  const fields = Object.entries(hidden).map(([k, v]) => `<input type="hidden" name="${k}" value="${esc(v)}">`).join("");
  const html = `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>長期記憶への接続許可</title></head>
<body style="font-family:sans-serif;max-width:420px;margin:40px auto;padding:0 16px;line-height:1.7">
<h2>長期記憶への接続許可が求められています</h2>
<p>許可した相手は、あなたの長期記憶を読み書きできるようになります。入力する前に、次の2つを確かめてください。</p>
<p><strong>1. アドレス欄のURLが、自分のサーバーのものか。</strong><br>
先頭が <code>https://</code> で、その次から最初の <code>/</code> までの名前（ホスト名）が、控えておいた自分の「〜.workers.dev」と<strong>1文字も違わず、完全に同じ</strong>であることを見ます。似ているだけの時や、後ろに別の文字が続く時は、入力せずに閉じてください。</p>
<p><strong>2. あなた自身が、今ChatGPTの画面で接続を始めたか。</strong><br>
メールやメッセージのリンクから開いた場合は、入力せずに閉じてください。</p>
<p>2つとも確かめたら、記憶パスワードを入れてください。</p>
<form method="POST" action="/authorize">${fields}
<input type="password" name="password" aria-label="記憶パスワード" style="width:100%;box-sizing:border-box;padding:10px;font-size:16px" autocomplete="current-password">
<button type="submit" style="margin-top:12px;padding:10px 20px;font-size:16px">許可する</button>
</form></body></html>`;
  return htmlResp(200, html);
}

async function handleAuthorizeSubmit(env, request) {
  const form = await request.formData();
  const get = (k) => (form.get(k) || "").toString();
  const problem = await authorizeProblem(env, get);
  if (problem) return jsonResp(400, problem);
  if (!(await takeAttempt(env))) {
    return htmlResp(429, "<!DOCTYPE html><html lang='ja'><meta charset='utf-8'><body style='font-family:sans-serif'>間違いが続いたため、止めています。10分ほど待ってから、もう一度お試しください。</body></html>");
  }
  const { gen, state: genIs } = await genState(env);
  if (gen === null || genIs === "unsaved") {
    return htmlResp(503, "<!DOCTYPE html><html lang='ja'><meta charset='utf-8'><body style='font-family:sans-serif'>このサーバーでは、今は新しい接続を許可できません。自分のサーバーのトップページを開いて、出ている案内を確かめてください。</body></html>");
  }
  if (!(await checkPassword(env, get("password")))) {
    return htmlResp(401, "<!DOCTYPE html><html lang='ja'><meta charset='utf-8'><body style='font-family:sans-serif'>記憶パスワードが違います。ブラウザの「戻る」で戻って、入れ直してください。</body></html>");
  }
  await env.DB.prepare("DELETE FROM auth_attempts").run();
  const redirectUri = get("redirect_uri");
  const state = get("state");
  const code = randomUrlSafe(32);
  const issued = await env.DB.batch([
    env.DB.prepare("DELETE FROM pending_clients WHERE client_id = ? AND " + GEN_GUARD).bind(get("client_id"), gen),
    env.DB.prepare("INSERT INTO oauth_codes_v2(code_hash, client_id, redirect_uri, code_challenge, expires_at, gen) SELECT ?, ?, ?, ?, ?, ? WHERE " + GEN_GUARD)
      .bind(await sha256Hex(code), get("client_id"), redirectUri, get("code_challenge"), nowSec() + CODE_TTL, gen, gen),
  ]);
  if (!issued[1].meta.changes) {
    return htmlResp(401, "<!DOCTYPE html><html lang='ja'><meta charset='utf-8'><body style='font-family:sans-serif'>接続の世代が変わったため、許可できませんでした。ChatGPTの画面から接続をやり直してください。</body></html>");
  }
  const q = new URLSearchParams({ code });
  if (state) q.set("state", state);
  return new Response(null, { status: 302, headers: { Location: `${redirectUri}?${q}`, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
}

const tokenResp = (status, obj) => jsonResp(status, obj, { "Cache-Control": "no-store" });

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
      if (clientId && clientId !== cid) return tokenResp(401, { error: "invalid_client" });
      clientId = cid;
      if (!clientSecret) clientSecret = csec;
    } catch { /* ignore */ }
  }
  const client = await getClient(env, clientId);
  if (!client) return tokenResp(401, { error: "invalid_client" });
  if (client.auth_method !== "none") {
    if (!client.client_secret_hash || !clientSecret || !constEq(await sha256Hex(clientSecret), client.client_secret_hash)) {
      return tokenResp(401, { error: "invalid_client" });
    }
  }
  const bad = (why) => tokenResp(400, { error: "invalid_grant", error_description: why });
  const gen = await currentGen(env);
  if (gen === null) return bad("not available");
  const mark = randomHex(16);
  if (grant === "authorization_code") {
    const codeHash = await sha256Hex(get("code"));
    const verifier = get("code_verifier");
    const redirectUri = get("redirect_uri");
    if (!redirectAllowed(redirectUri) || !JSON.parse(client.redirect_uris || "[]").includes(redirectUri)) return bad("redirect_uri mismatch");
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return bad("PKCE required");
    // Client, redirect, PKCE, expiry, generation and "not used yet" are all
    // conditions of the single statement that spends the code.
    const spend = env.DB.prepare("UPDATE oauth_codes_v2 SET used_by = ? WHERE code_hash = ? AND used_by IS NULL AND client_id = ? AND redirect_uri = ? AND code_challenge = ? AND expires_at > ? AND gen = ? AND gen = " + MAX_GEN + " AND " + LEVEL_OK)
      .bind(mark, codeHash, clientId, redirectUri, await sha256Url(verifier), nowSec(), gen);
    const pair = await spendAndIssue(env, spend, "SELECT 1 FROM oauth_codes_v2 WHERE code_hash = ? AND used_by = ?", [codeHash, mark], clientId, gen);
    return pair ? tokenResp(200, pair) : bad("code is invalid, expired or already used");
  }
  if (grant === "refresh_token") {
    const oldHash = await sha256Hex(get("refresh_token"));
    const spend = env.DB.prepare("UPDATE oauth_tokens_v2 SET revoked = 1, used_by = ? WHERE token_hash = ? AND kind = 'refresh' AND revoked = 0 AND client_id = ? AND expires_at > ? AND gen = ? AND gen = " + MAX_GEN + " AND " + LEVEL_OK)
      .bind(mark, oldHash, clientId, nowSec(), gen);
    const pair = await spendAndIssue(env, spend, "SELECT 1 FROM oauth_tokens_v2 WHERE token_hash = ? AND used_by = ?", [oldHash, mark], clientId, gen);
    return pair ? tokenResp(200, pair) : bad("refresh token is invalid, expired or already used");
  }
  return tokenResp(400, { error: "unsupported_grant_type" });
}

// ---- MCP endpoint ----

async function handleMcp(env, request, BASE) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const gen = await currentGen(env);
  if (gen === null || !(await tokenValid(env, token, "access"))) {
    const meta = `${BASE}/.well-known/oauth-protected-resource`;
    return jsonResp(401, { error: "unauthorized" }, { "WWW-Authenticate": `Bearer resource_metadata="${meta}", scope="memory"` });
  }
  let payload = {};
  try { payload = await request.json(); } catch { payload = {}; }
  if (!payload || typeof payload !== "object" || Array.isArray(payload) || typeof payload.method !== "string") {
    return jsonResp(400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request" } });
  }
  const [status, obj] = await mcpHandle(env, payload, gen);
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
    "CREATE TABLE IF NOT EXISTS auth_generations_v2 (id INTEGER PRIMARY KEY AUTOINCREMENT, fp TEXT NOT NULL, version_id TEXT NOT NULL, version_ts_ms INTEGER NOT NULL, created_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS oauth_codes_v2 (code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, expires_at INTEGER NOT NULL, gen INTEGER NOT NULL, used_by TEXT)",
    "CREATE TABLE IF NOT EXISTS oauth_tokens_v2 (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL, expires_at INTEGER NOT NULL, gen INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, used_by TEXT)",
    // v1.2.7: auth tables moved to new names so old-version code cannot touch
    // the current generation/codes/tokens. Old auth tables are dropped; old
    // connections must re-authorize. Memories are untouched. Note: this does
    // not by itself stop old code from reading memories if it can still be
    // reached and re-authorize with an old password -- disable version URLs
    // and do not roll back to a pre-v1.2.7 version (see README).
    "DROP TABLE IF EXISTS generations",
    "DROP TABLE IF EXISTS oauth_codes",
    "DROP TABLE IF EXISTS oauth_tokens",
    "CREATE TABLE IF NOT EXISTS auth_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL)",
    // Codes and tokens issued by v1.2.0 or older are dropped for good. Memories are untouched.
    "CREATE TABLE IF NOT EXISTS pending_clients (client_id TEXT PRIMARY KEY, at INTEGER NOT NULL)",
    "DROP TABLE IF EXISTS codes",
    "DROP TABLE IF EXISTS tokens",
    "CREATE TABLE IF NOT EXISTS memories (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, content TEXT, tags TEXT DEFAULT '', created_at INTEGER, updated_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS memory_history (id INTEGER PRIMARY KEY AUTOINCREMENT, memory_id INTEGER, old_content TEXT, note TEXT, changed_at INTEGER)",
  ];
  // Skip the CREATE statements when everything is already there (see above).
  const have = new Set((await env.DB.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()).results.map((r) => r.name));
  for (const sql of stmts) {
    const [, verb, table] = /^(CREATE|DROP) TABLE IF (?:NOT )?EXISTS (\w+)/.exec(sql);
    if ((verb === "CREATE") !== have.has(table)) await env.DB.prepare(sql).run();
  }
  schemaReady = true;
}

async function handleRoot(env, BASE) {
  // Opening this page is enough to notice a changed password and cut old connections.
  const { state, here, recorded } = await genState(env);
  const note = {
    current: "✅ 準備できています。この版が、記録されている版と一致しています。",
    older: "⚠️ この版でも今の接続は使えますが、記録されている版とは違う、前の版です。変更の完了は、このページでは確かめられません。最新の版を反映して、開き直してください。",
    unsaved: "⏳ 変更はまだ終わっていません。データベースに記録できませんでした。しばらく待ってから、このページを開き直してください。",
    unset: "⚠️ 記憶パスワード（MEMORY_PASSWORD）が未設定か、8文字未満か、見本のままです。Cloudflareの画面で設定し直してください。",
    metadata: "⚠️ 記憶パスワードは設定されていますが、サーバーの版の情報（CF_VERSION_METADATA）を読み取れません。wrangler.toml の [version_metadata] があるか確かめて、もう一度反映してください。",
    refused: "⚠️ この版は、今は使われていない版です。記憶パスワードを入れ直して、新しい版として反映してください。前の版へは戻さないでください。",
    code: "⚠️ このサーバーのプログラムは古いため、使えません。最新のプログラムを、新しい版として反映してください。",
  }[state];
  // Only the end of the id: its beginning is part of the version URL.
  const label = (v) => v ? `末尾 <code>${esc(v.id.slice(-12))}</code>、作成 ${new Date(v.tsMs).toISOString()}` : "なし";
  const html = `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>長期記憶サーバー</title></head>
<body style="font-family:sans-serif;max-width:560px;margin:60px auto;padding:0 16px;line-height:1.8">
<h2>あなたの長期記憶サーバー</h2>
<p>${note}</p>
<p>この版：${label(here)}<br>記録されている版：${label(recorded)}</p>
<p>ChatGPTに登録するURLは次のとおりです（末尾の <code>/mcp</code> まで含めてコピーしてください）。</p>
<p style="background:#f4f4f4;padding:12px;border-radius:8px;word-break:break-all"><code>${BASE}/mcp</code></p>
<p>OpenAIやCloudflareの公式のものではありません。動作や安全性の保証はなく、自己責任で使うものです。</p>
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
        if (path === "/") return await handleRoot(env, BASE);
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
        if (path === "/authorize") return await handleAuthorizeForm(env, url);
        if (path === "/health") return jsonResp(200, { ok: true, password_set: await passwordIsSet(env) });
        if (path === "/mcp") return jsonResp(405, { error: "method not allowed" });
        return jsonResp(404, { error: "not found" });
      }
      if (request.method === "POST") {
        if (path === "/register") return await handleRegister(env, request);
        if (path === "/authorize") return await handleAuthorizeSubmit(env, request);
        if (path === "/token") return await handleToken(env, request);
        if (path === "/mcp") return await handleMcp(env, request, BASE);
        return jsonResp(404, { error: "not found" });
      }
      return jsonResp(405, { error: "method not allowed" });
    } catch (e) {
      console.log("ERROR", path, e && e.stack ? e.stack : String(e));
      return jsonResp(500, { error: "internal error" });
    }
  },
};
