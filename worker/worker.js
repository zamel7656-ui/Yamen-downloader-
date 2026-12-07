// yamen-stats — Cloudflare Worker counter for YZ Player (free tier).
// Version: 2026-12-07 — §14 audit hardening (v1.0.21).
//   CR-1 worker: /sync shape-validates content per file name (allowlist
//     = the player's LICENSE_FILES + distributor-accounts.json, which is
//     push-only for the registry and NEVER served publicly — see below).
//   CR-2 + CR-4 worker: generate_request is authenticated (Ed25519,
//     distributor keypair, verified against the stored
//     distributor-accounts registry), requires a non-empty request_id
//     supplied by the distributor's panel (the worker uses it as the
//     report id), and enforces a per-distributor daily quota of 100
//     serials/day (UTC day). Unsigned/legacy requests are refused.
//   H-1: rate limiting — 1 heartbeat/min per device (server time),
//     20 installs/opens per IP/day, per-device/per-serial caps on the
//     act queue; 429 when limited. Install/open counters are the
//     sheddable class; activate/pin/generate/heartbeat/swap are never
//     shed for budget reasons.
//   H-15: separate act-queue keys + caps per event type; overflow
//     spills to act-overflow:<date>:<event> instead of dropping the
//     oldest; floods are visible via the `floods` field of /stats and
//     /activations (derived from overflow keys — zero extra writes).
//   H-16: stale beats (last_seen older than stored) are ignored;
//     tier ∈ {free, pro, trial}, state ∈ the 11 states evaluate()
//     emits; negative numbers rejected (days_left allows -1 only:
//     the player's unlimited-admin sentinel, license.js:1876).
//   H-17: NO CHANGE to /parental (stays for back-compat until the
//     player switches to the panel-signed parental file).
//   M-20: client timestamps rejected when >5 min in the future or
//     >24 h old, except replays flagged queued:true / wiped:true
//     (age capped at 7 days).
//   M-21: "swap" handler (validate like activate, event "swap").
//   M-22: /heartbeats, /activations, /stats paginated (limit +
//     cursor); /activations/ack scoped to named days; /stats cached.
//   M-23: retry loops with re-read on the read-modify-write paths;
//     corrupt stored sync data is REJECTED, not "any version OK".
//   M-24: /generate delivery verifies the request exists and the
//     distributor matches; overwrites rejected unless same
//     distributor; receipt endpoint POST /generate/<id>/ack (Ed25519
//     over request_id + "|" + distributor, same registry).
//   M-25: TTLs — seen:o: 2 days, seen:i: 90 days, act: 35 days,
//     hb: 30 days. Parental keys stay persistent by design.
//   L-17: ?key= still accepted during the migration window;
//     authenticated responses do NOT send access-control-allow-origin
//     * (public responses keep it).
//   L-18: /activations/ack caps ids at 500, optional event filter.
//   L-19: generate_request: tier ∈ {free, pro}, months INTEGER 1–120
//     (this CHANGES the §4 worker rule of 0–120), device_id ≤128,
//     mac ≤64.
//   L-20: allowlist for /sync push/serve (see SYNC_ALLOWLIST).
//     distributor-accounts.json as published TODAY carries scrypt
//     password_hash values (panel admin_logic.py
//     distributor_accounts_payload) — it is NOT public-keys-only,
//     so it is NOT allowlisted for public serving: the push is
//     accepted, the registry copy stored is redacted (password_hash
//     / private_key stripped), and GET /sync/distributor-accounts.json
//     serves the as-pushed copy ONLY with a valid STATS_KEY (the
//     owner's panel restore/login flows need the hashes until the
//     panel's H-5 fix lands). Anonymous GET returns 404.
//   COV-1/2/4/5: heartbeat stores reason, free_grace_days_left,
//     admin_activated, app_lock_enabled, time_source, events,
//     kids_locked, daily_limit_remaining_min, profile_name,
//     update_version; activate/pin/generate/swap reports store
//     app / version / platform.
// §13 (v1.0.21): hb records also store current_title, last_error (+
// last_error_at), activation_attempts (+ activation_attempt_result) —
// "everything in the player shows in the panel". last_error and
// activation_attempts accept a flat form (string / number) or an
// object form ({message, at} / {count, last_result}); both are
// normalised to the same flat stored fields.
// §2 (v1.0.21): hb records store the full heartbeat fields
// (device_name, mac, playing, play_kind, profile_slot, uptime_s,
// days_left, lock_state, update_available, maintenance_active,
// offline_since, trigger) for the panel Devices screen.
// generate_request / generate relay endpoints for distributor
// auto-approve (§4, v1.0.21): the distributor's panel asks the
// worker, the owner's panel auto-approves and relays the code
// ENCRYPTED (sealed box to the distributor's public key) — the
// plaintext code never sits on the worker or GitHub.
//
// Bindings (dashboard): KV namespace bound as STATS_KV.
// Env var (dashboard, encrypted): STATS_KEY — secret for /stats and
// /activations.
//
//   POST /ping  {app, v, platform, event: "install"|"open", id}
//     - country comes from request.cf.country (Cloudflare, from the
//       request IP — no GPS, no personal data, no serial, no name).
//     - an install is counted once per id; an open once per id per day.
//     - keys: day:<YYYY-MM-DD>:<event>:<CC> and tot:<event>:<CC>.
//     - max 20 counted installs/opens per IP per day (429 over that).
//   POST /ping  {app, v, platform, event: "activate", serial_hash,
//                device_id, mac, result, timestamp}
//     - activation-attempt report from the player. serial_hash only —
//       the raw serial is NEVER stored or sent. One KV write per
//       report: appended to the per-day, per-type queue key
//       act:<YYYY-MM-DD>:activate (capped at 500 entries; overflow
//       spills to act-overflow:<YYYY-MM-DD>:activate, 35-day TTL).
//   GET /stats?key=STATS_KEY[&limit=&cursor=&days=]
//     - {totals, by_country, by_day, floods} for the admin panel.
//       Computed aggregates are cached 5 min in KV (stats:cache).
//       by_country paginates (limit default 50, max 200, cursor =
//       offset); by_day covers `days` days (default 14, max 30).
//   GET /activations?key=STATS_KEY[&limit=&cursor=&days=&event=]
//     - {ok, activations:[...], next_cursor, floods} flat list,
//       newest first. limit default 100, max 500; cursor is the
//       offset into the newest-first list; days default 30, max 30;
//       event filters to one queue type. Overflow entries carry
//       overflow:true.
//   POST /activations/ack  {key: STATS_KEY, ids: [...], event?, days?}
//     - removes the listed reports from the queue; {ok, acked: N}.
//       ids capped at 500; event (optional) restricts the ack to one
//       queue type; days (optional, ["YYYY-MM-DD", ...], max 30)
//       scopes which day keys are scanned (default: last 7 days).
//   POST /parental  {serial_hash, rules}
//     - saves parental rules for one serial (keyed by its SHA-256 hash).
//       One KV write per save. See README for the rules schema.
//       UNCHANGED in §14 (H-17): stays until the player switches to
//       the panel-signed parental file.
//   GET /parental?hash=<serial_hash>
//     - {ok, rules} — rules is null when no rules were ever saved.
//       No STATS_KEY needed: the hash IS the capability (only someone
//       who knows the serial can compute it).
//   POST /ping  {app, v, platform, event: "pin_reset_request",
//                serial_hash, device_id, mac, timestamp}
//     - PIN-reset request from the player (app-lock PIN forgotten).
//       Stored in the per-day, per-type queue act:<date>:
//       pin_reset_request (cap 200/day), with
//       event:"pin_reset_request" preserved so the panel can branch
//       on it (never counts toward failures, never bans). serial_hash
//       may be "" (admin-activated device, no typed serial).
//   POST /ping  {app, v, platform, event: "heartbeat", serial_hash,
//                device_id, mac, state, tier, version, timestamp, ...}
//     - Player pulse: stored as last_seen per (serial_hash, device_id)
//       under hb:<serial_hash>:<device_id>, 30-day TTL. The panel
//       reads them via GET /heartbeats. A beat is telemetry, never
//       proof. Max 1 beat/min per device (429 over that); a beat
//       whose last_seen is older than the stored one is ignored
//       ({ok:true, stale:true}, no write).
//   GET /heartbeats?key=STATS_KEY[&limit=&cursor=]
//     - {ok, heartbeats:[...], next_cursor} — one KV-list page per
//       call (limit default 100, max 500); records in the page are
//       sorted by last_seen, newest first. next_cursor is the KV
//       list cursor (null when done).
//   POST /ping  {app, v, platform, event: "generate_request",
//                distributor, distributor_name, count, profile,
//                months, tier, timestamp, request_id, username, sig}
//     - Distributor generate request (panel v1.0.21 §4 + §14 CR-2):
//       authenticated with the distributor's Ed25519 keypair — see
//       the CR-2 AUTH CONTRACT below. Stored in the per-day, per-type
//       queue act:<date>:generate_request (cap 200/day), with
//       event:"generate_request" preserved so the owner's panel can
//       pull it via GET /activations (same mechanism as §58) and
//       auto-approve it. Returns {ok, queued, id} — id IS the
//       distributor-supplied request_id, the key the distributor's
//       panel polls for the encrypted code. Per-distributor daily
//       quota: 100 serials/day (429 "quota exceeded" over that).
//   POST /ping  {app, v, platform, event: "swap", serial_hash,
//                device_id, mac, timestamp}
//     - Device-swap report from the player (M-21). Validated like
//       activate (serial_hash may be ""), stored in the per-day,
//       per-type queue act:<date>:swap (cap 200/day) with
//       event:"swap" so the panel learns of swaps.
//   POST /generate  {key: STATS_KEY, request_id, distributor, ciphertext}
//     - Owner's panel relays the generated serial code ENCRYPTED
//       (sealed box to the distributor's public key) for one
//       generate request. Stored as gen:<request_id>, 7-day TTL.
//       STATS_KEY required. The worker never sees the plaintext.
//       The request must exist in the generate_request queue and
//       the distributor must match it; an overwrite by a DIFFERENT
//       distributor is rejected (same distributor may re-deliver).
//   GET /generate/<request_id>
//     - Distributor's panel fetches the encrypted code for its
//       request. Public read: the ciphertext is opaque without the
//       distributor's private key, and the id is an unguessable
//       UUID. 404 while the owner has not approved yet. Includes
//       acked / acked_at when the distributor confirmed receipt.
//   POST /generate/<request_id>/ack  {distributor, username, sig}
//     - Delivery receipt: the distributor confirms successful
//       decrypt. Authenticated like CR-2 — Ed25519 signature over
//       request_id + "|" + distributor with the distributor's
//       keypair, verified against the stored accounts file.
//       Stored as gen-ack:<request_id>, 30-day TTL.
//   POST /sync  {key: STATS_KEY, name, version, content}
//     - Live channel: the panel pushes a license file's content +
//       a monotonically increasing version after every successful
//       GitHub publish. Stored as lic:<name>. The worker NEVER
//       verifies signatures — the signature lives inside the content
//       and the player verifies it. A version <= the stored version
//       is rejected (400 "stale version") so an old signed file
//       replayed cannot overwrite a newer one. Corrupt stored data
//       is rejected (400 "corrupt stored data"), never treated as
//       "any version OK". Only allowlisted names are accepted.
//       distributor-accounts.json is push-only for the registry
//       (see L-20 note above) and is NOT added to the version vector.
//   GET /sync
//     - {ok, versions:{<name>: <version>, ...}} version vector, tiny.
//       Public, no-store. The player polls this every 15 s.
//   GET /sync/<name>
//     - {ok, name, version, updated_at, content} or 404. Public,
//       no-store — except distributor-accounts.json, which needs
//       STATS_KEY (see L-20 note above).
//
// CR-2 AUTH CONTRACT (generate_request + generate ack):
//   The distributor keypair is Ed25519, created at account creation
//   (panel, roles.add_user path); the private key is in the
//   distributor's vault; the public key (HEX, 32 bytes) is published
//   in distributor-accounts.json under `signing_public_key` (alias
//   `ed25519_public_key` also accepted). NOTE: the file's existing
//   `public_key` field is the X25519 sealed-box key for the §4 code
//   relay — it is NOT the signing key and is never used here.
//   The distributor's panel signs the canonical request string:
//     canonical = distributor + "|" + distributor_name + "|" + count
//       + "|" + profile + "|" + months + "|" + tier + "|" + timestamp
//       + "|" + request_id
//   (all as strings, "" for absent optionals). Signature is Ed25519,
//   hex-encoded, sent as field `sig`; the request also carries
//   `username` (the distributor's panel username). The worker
//   verifies: (1) request_id non-empty; (2) username exists in the
//   stored distributor-accounts registry (pushed via /sync — see
//   above); (3) username exists, not suspended, linked distributor
//   == request distributor field; (4) Ed25519 verify of sig over the
//   canonical string with the registry public key (WebCrypto first,
//   pure-JS RFC 8032 fallback — never "trust the request's key");
//   (5) per-distributor daily quota 100 serials/day (sum of count
//   across queued requests per distributor per UTC day, KV counter
//   quota:gen:<distributor>:<YYYY-MM-DD>, 1-day TTL); (6) shape
//   validation (tier ∈ {free, pro}, months integer 1–120,
//   count integer 1–100, device_id ≤128, mac ≤64).
//   The generate-ack canonical string is: request_id + "|" +
//   distributor, signed the same way, same registry checks.
//
// Limits (free tier): 100k Worker requests/day, 100k KV reads/day,
// 1k KV writes/day, 1k KV lists/day, 1k KV deletes/day. A KV list()
// is metered separately from reads — that is why GET /sync reads one
// key instead of listing.
// Exact per-call costs:
//   POST /ping install/open, counted: 3 reads + 4 writes (dedupe
//     read, IP-budget read, mark + 2 bumps + IP counter); a repeat
//     (dedupe hit) is 1 read, 0 writes. POST /ping activate or
//     pin_reset_request or swap: 1 read + 1 write (+1 read for the
//     per-device cap check, folded into the same read). POST /ping
//     generate_request: reads for registry + dedup + quota, 1 write
//     for the queue + 1 for the quota counter. POST /ping heartbeat:
//     1 read + 1 write (the read is the rate-limit / stale check).
//     GET /sync: 1 read, 0 lists. GET /sync/<name>: 1 read.
//     POST /sync: 2 reads + 2 writes (vector write retried on
//     failure). GET /activations: reads only until the page is full
//     (early exit, newest days first). GET /heartbeats: 1 list +
//     1 read per device on the page. GET /stats: 1 read when the
//     5-min cache is warm, else ~15 lists + reads. POST
//     /activations/ack: reads/writes for the named days only
//     (default: last 7 days).
// The binding constraint is KV WRITES: a heartbeat every 5 min is
// 288 writes/day/device, so the free tier covers ~3 devices on
// heartbeats alone (install/open counters alone would cover ~300
// devices/day). Past that, lengthen the beat interval (player-side)
// or move the counters to D1 (100k writes/day free) or a paid plan.

function json(data, status, opts) {
  var headers = {
    "content-type": "application/json",
    "cache-control": "no-store",
  };
  // L-17: authenticated responses do NOT get the wildcard CORS
  // header; public responses keep it. (Preflight OPTIONS still
  // answers * — see the router.)
  if (!opts || !opts.authenticated) {
    headers["access-control-allow-origin"] = "*";
    headers["access-control-allow-methods"] = "GET, POST, OPTIONS";
    headers["access-control-allow-headers"] = "content-type";
  }
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: headers,
  });
}

function jsonAuth(data, status) {
  return json(data, status, { authenticated: true });
}

function todayUTC() {
  return new Date().toISOString().slice(0, 10);
}

function dayKey(dateStr, event, cc) {
  return "day:" + dateStr + ":" + event + ":" + cc;
}

function totKey(event, cc) {
  return "tot:" + event + ":" + cc;
}

// --- TTLs (M-25; seconds) --------------------------------------------------
var SEEN_OPEN_TTL = 2 * 86400; // seen:o: 2 days
var SEEN_INSTALL_TTL = 90 * 86400; // seen:i: 90 days
var ACT_TTL = 35 * 86400; // act: (+ overflow, ack rewrites) 35 days
var HB_TTL = 30 * 86400; // hb: 30 days (panel treats missing beat as offline)
var GEN_TTL_SECONDS = 7 * 86400; // gen: 7 days (unchanged)
var GEN_ACK_TTL = 30 * 86400; // gen-ack: 30 days
var QUOTA_TTL = 86400; // quota:gen: 1 day
var STATS_CACHE_TTL = 300; // stats:cache 5 min
var RL_IP_TTL = 2 * 86400; // rl:ip: 2 days (covers the day boundary)
var HB_MIN_INTERVAL_MS = 60000; // H-1: max 1 heartbeat/min per device
var IP_INSTALL_OPEN_PER_DAY = 20; // H-1: max 20 installs/opens per IP/day
var DAILY_QUOTA_SERIALS = 100; // CR-2: max 100 serials/day per distributor
var ACK_MAX_IDS = 500; // L-18

// --- Act queue (H-15): one key + cap per event type -------------------------
var ACT_EVENTS = ["activate", "pin_reset_request", "generate_request", "swap"];
var ACT_TYPE_CAPS = {
  activate: 500,
  pin_reset_request: 200,
  generate_request: 200,
  swap: 200,
};
var ACT_OVERFLOW_CAP = 500;
var PER_DEVICE_DAY_CAP = 20; // per device_id per event type per day
var PER_SERIAL_DAY_CAP = 100; // per serial_hash per event type per day
var PER_DISTRIBUTOR_REQUESTS_DAY_CAP = 20; // generate_request count per distributor per day

function actTypeKey(dateStr, event) {
  return "act:" + dateStr + ":" + event;
}
function actOverflowKey(dateStr, event) {
  return "act-overflow:" + dateStr + ":" + event;
}
function actDayKey(dateStr) {
  return "act:" + dateStr; // legacy shared key (pre-§14 writes only)
}

// All queue keys for one day: legacy + per-type + overflow. `event`
// (optional) restricts to one type (+ its overflow); legacy keys are
// always included because old entries carry their own event field.
function actKeysForDay(dateStr, event) {
  var keys = [actDayKey(dateStr)];
  var types = event ? [event] : ACT_EVENTS;
  for (var i = 0; i < types.length; i++) {
    keys.push(actTypeKey(dateStr, types[i]));
    keys.push(actOverflowKey(dateStr, types[i]));
  }
  return keys;
}

function isOverflowKey(name) {
  return name.indexOf("act-overflow:") === 0;
}

var HEX64 = /^[0-9a-fA-F]{64}$/;
var HEX128 = /^[0-9a-fA-F]{128}$/;
var ISO_PREFIX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
var DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;

// Heartbeat enums (H-16). State: the 11 states evaluate() emits in
// license.js (killed, suspended, revoked, not_found, expired, ok,
// free_disabled, not_activated, free, offline_expired, bad_signature
// — "activated" is never emitted, H-19). Tier: free/pro/trial.
var HB_STATE_ENUM = [
  "killed", "suspended", "revoked", "not_found", "expired", "ok",
  "free_disabled", "not_activated", "free", "offline_expired",
  "bad_signature",
];
var HB_TIER_ENUM = ["free", "pro", "trial"];

function countryOf(request) {
  var cc = (request.cf && request.cf.country) || "XX";
  return String(cc).toUpperCase().slice(0, 2);
}

function clientIp(request) {
  // Cloudflare always sets cf-connecting-ip in production. When it
  // is absent (tests, non-CF fronting) the IP bucket is skipped
  // rather than lumping every caller into one bucket.
  try {
    if (!request.headers || typeof request.headers.get !== "function") {
      return null;
    }
    var ip = request.headers.get("cf-connecting-ip");
    if (typeof ip !== "string") return null;
    ip = ip.trim();
    if (!ip || ip.length > 64) return null;
    return ip;
  } catch (e) {
    return null;
  }
}

function newReportId() {
  try {
    if (typeof crypto !== "undefined" && crypto.randomUUID) {
      return crypto.randomUUID();
    }
  } catch (e) {}
  return (
    Date.now().toString(36) +
    "-" +
    Math.floor(Math.random() * 0xffffffff).toString(16)
  );
}

function parsePagination(url, defLimit, maxLimit) {
  var limit = parseInt(url.searchParams.get("limit") || "", 10);
  if (isNaN(limit) || limit < 1) limit = defLimit;
  if (limit > maxLimit) limit = maxLimit;
  var cursorRaw = url.searchParams.get("cursor") || "";
  var cursor = parseInt(cursorRaw, 10);
  if (isNaN(cursor) || cursor < 0) cursor = 0;
  return { limit: limit, cursor: cursor };
}

function parseDaysParam(url, defDays, maxDays) {
  var v = parseInt(url.searchParams.get("days") || "", 10);
  if (isNaN(v) || v < 1) return defDays;
  return Math.min(v, maxDays);
}

// M-20: client timestamps must be fresh — at most ~5 min in the
// future, at most ~24 h old — except replays flagged queued:true
// (player re-sends failed reports with queued:true, license.js:2195)
// or wiped:true (swap reports re-sent after a wipe), whose age is
// capped at 7 days. Returns an error string or null.
function timestampFreshness(body) {
  var t = Date.parse(body.timestamp);
  if (isNaN(t)) return "bad timestamp";
  var now = Date.now();
  if (t > now + 5 * 60 * 1000) return "timestamp in future";
  var maxAgeMs =
    body.queued === true || body.wiped === true
      ? 7 * 86400000
      : 24 * 3600000;
  if (now - t > maxAgeMs) return "timestamp too old";
  return null;
}

function optString(body, name, maxLen) {
  if (body[name] === undefined || body[name] === null) return null;
  if (typeof body[name] !== "string" || body[name].length > maxLen) {
    return "bad " + name;
  }
  return null;
}

function numCheck(body, name, min, integer) {
  var v = body[name];
  if (v === undefined || v === null) return null;
  if (typeof v !== "number" || !isFinite(v)) return "bad " + name;
  if (integer && Math.floor(v) !== v) return "bad " + name;
  if (v < min) return "bad " + name;
  return null;
}

// --- Ed25519 verification (CR-2 / M-24) -------------------------------------
// Fast path: WebCrypto (Ed25519 namedCurve). Fallback: minimal pure-JS
// RFC 8032 verify (BigInt Edwards arithmetic) with SHA-512 from
// subtle.digest. If neither path can run, verification FAILS and the
// request is refused — the worker never falls back to trusting the
// request's own key.
function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0) return null;
  if (!/^[0-9a-fA-F]*$/.test(hex)) return null;
  var out = new Uint8Array(hex.length / 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  var out = "";
  for (var i = 0; i < bytes.length; i++) {
    var h = bytes[i].toString(16);
    out += h.length === 1 ? "0" + h : h;
  }
  return out;
}

function concatBytes(parts) {
  var total = 0;
  for (var i = 0; i < parts.length; i++) total += parts[i].length;
  var out = new Uint8Array(total);
  var off = 0;
  for (var j = 0; j < parts.length; j++) {
    out.set(parts[j], off);
    off += parts[j].length;
  }
  return out;
}

async function sha512Bytes(data) {
  if (typeof crypto === "undefined" || !crypto.subtle) {
    throw new Error("no subtle crypto");
  }
  var digest = await crypto.subtle.digest("SHA-512", data);
  return new Uint8Array(digest);
}

var ED_Q = (1n << 255n) - 19n;
var ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
var ED_D = null;
var ED_SQRT_M1 = null;
var ED_B_ENC_HEX =
  "5866666666666666666666666666666666666666666666666666666666666666";

function edMod(a) {
  var r = a % ED_Q;
  return r < 0n ? r + ED_Q : r;
}
function edInv(a) {
  var lm = 1n;
  var hm = 0n;
  var low = edMod(a);
  var high = ED_Q;
  while (low > 1n) {
    var r = high / low;
    var nm = hm - lm * r;
    var nw = high - low * r;
    hm = lm;
    lm = nm;
    high = low;
    low = nw;
  }
  return edMod(lm);
}
function edPow(base, exp) {
  var r = 1n;
  var x = edMod(base);
  var e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * x) % ED_Q;
    x = (x * x) % ED_Q;
    e >>= 1n;
  }
  return r;
}
function edD() {
  if (ED_D === null) ED_D = edMod(-121665n * edInv(121666n));
  return ED_D;
}
function edSqrtM1() {
  if (ED_SQRT_M1 === null) ED_SQRT_M1 = edPow(2n, (ED_Q - 1n) / 4n);
  return ED_SQRT_M1;
}
function edLeToBig(bytes) {
  var v = 0n;
  for (var i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}
function edBigToLe(v) {
  var out = new Uint8Array(32);
  var x = v;
  for (var i = 0; i < 32; i++) {
    out[i] = Number(x & 255n);
    x >>= 8n;
  }
  return out;
}
function edDecompress(enc) {
  if (!enc || enc.length !== 32) return null;
  var y = edLeToBig(enc) & ((1n << 255n) - 1n);
  var sign = (enc[31] >> 7) & 1;
  if (y >= ED_Q) return null;
  var d = edD();
  var y2 = (y * y) % ED_Q;
  var u = edMod(y2 - 1n);
  var v = edMod(d * y2 + 1n);
  var v3 = edPow(v, 3n);
  var v7 = edPow(v, 7n);
  var x = edMod(u * v3 * edPow(edMod(u * v7), (ED_Q - 5n) / 8n));
  var vx2 = (((v * x) % ED_Q) * x) % ED_Q;
  if (edMod(vx2 - u) === 0n) {
    // x is correct as recovered.
  } else if (edMod(vx2 + u) === 0n) {
    x = (x * edSqrtM1()) % ED_Q;
  } else {
    return null;
  }
  if (Number(x & 1n) !== sign) x = ED_Q - x;
  return { x: x, y: y };
}
function edAdd(p, q) {
  var d = edD();
  var x1 = p.x;
  var y1 = p.y;
  var x2 = q.x;
  var y2 = q.y;
  var dxx = (((d * x1) % ED_Q) * x2) % ED_Q;
  var dxy = (dxx * y1) % ED_Q;
  var dxyy = (dxy * y2) % ED_Q;
  // Edwards addition for Ed25519 (a = -1): x3 = (x1*y2 + x2*y1) /
  // (1 + d*x1*x2*y1*y2); y3 = (y1*y2 + x1*x2) / (1 - d*x1*x2*y1*y2)
  // — the y numerator is a PLUS because a = -1.
  var x3 = edMod((x1 * y2 + x2 * y1) * edInv(edMod(1n + dxyy)));
  var y3 = edMod((y1 * y2 + x1 * x2) * edInv(edMod(1n - dxyy)));
  return { x: x3, y: y3 };
}
function edScalarMult(s, p) {
  var r = { x: 0n, y: 1n }; // identity point
  var add = p;
  var k = s;
  while (k > 0n) {
    if (k & 1n) r = edAdd(r, add);
    add = edAdd(add, add);
    k >>= 1n;
  }
  return r;
}

// Pure-JS RFC 8032 Ed25519 verify. Exported by name so the test
// suite can exercise the fallback path directly (the deployed
// Worker normally takes the WebCrypto path).
export async function ed25519VerifyPure(pubBytes, sigBytes, msgBytes) {
  if (!pubBytes || pubBytes.length !== 32) return false;
  if (!sigBytes || sigBytes.length !== 64) return false;
  var rEnc = sigBytes.slice(0, 32);
  var R = edDecompress(rEnc);
  var A = edDecompress(pubBytes);
  if (!R || !A) return false;
  var S = edLeToBig(sigBytes.slice(32, 64));
  if (S >= ED_L) return false;
  var hBytes = await sha512Bytes(concatBytes([rEnc, pubBytes, msgBytes]));
  var h = edLeToBig(hBytes) % ED_L;
  var B = edDecompress(hexToBytes(ED_B_ENC_HEX));
  if (!B) return false;
  var left = edScalarMult(S, B);
  var right = edAdd(R, edScalarMult(h, A));
  return left.x === right.x && left.y === right.y;
}

async function ed25519Verify(pubHex, sigHex, msgStr) {
  var pub = hexToBytes(pubHex);
  var sig = hexToBytes(sigHex);
  if (!pub || pub.length !== 32 || !sig || sig.length !== 64) return false;
  var msg = new TextEncoder().encode(msgStr);
  try {
    if (typeof crypto !== "undefined" && crypto.subtle) {
      var key = await crypto.subtle.importKey(
        "raw",
        pub,
        { name: "Ed25519" },
        false,
        ["verify"]
      );
      return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg);
    }
  } catch (e) {
    // Fall through to the pure-JS implementation.
  }
  try {
    return await ed25519VerifyPure(pub, sig, msg);
  } catch (e) {
    return false;
  }
}

// --- Counters / retry helpers (M-23) ---------------------------------------
// KV has no atomic increment and no versions: the read-modify-write
// paths below retry with a FRESH re-read (up to 3 attempts) and check
// for their own id where one exists, so a concurrent writer's report
// is not silently clobbered by a stale read.
async function bump(kv, key) {
  for (var attempt = 0; attempt < 3; attempt++) {
    var cur = parseInt((await kv.get(key)) || "0", 10) || 0;
    var next = cur + 1;
    try {
      await kv.put(key, String(next));
      var back = parseInt((await kv.get(key)) || "0", 10) || 0;
      if (back >= next) return next;
    } catch (e) {
      if (attempt === 2) throw e;
    }
  }
  return 0;
}

// --- Act queue (H-15) -------------------------------------------------------
// Append one report to today's per-type queue. Returns
// {stored:true} / {stored:true, dedup:true} / {stored:true,
// overflow:true} / {limited:true, reason}. A corrupt stored day list
// is NOT silently reset to []: the report spills to the overflow key
// (so it is preserved and visible) and the spill is flagged.
async function spillActOverflow(kv, day, event, report) {
  var key = actOverflowKey(day, event);
  var list = [];
  try {
    list = JSON.parse((await kv.get(key)) || "[]");
  } catch (e) {
    throw new Error("corrupt overflow");
  }
  if (!Array.isArray(list)) throw new Error("corrupt overflow");
  for (var i = 0; i < list.length; i++) {
    if (list[i] && list[i].id === report.id) return false;
  }
  if (list.length >= ACT_OVERFLOW_CAP) return false;
  list.push(report);
  await kv.put(key, JSON.stringify(list), { expirationTtl: ACT_TTL });
  return true;
}

async function appendActReport(kv, report) {
  var day = todayUTC();
  var event =
    ACT_EVENTS.indexOf(report.event) !== -1 ? report.event : "activate";
  var key = actTypeKey(day, event);
  var cap = ACT_TYPE_CAPS[event];
  for (var attempt = 0; attempt < 3; attempt++) {
    var raw = await kv.get(key);
    var list;
    var corrupt = false;
    if (!raw) {
      list = [];
    } else {
      try {
        list = JSON.parse(raw);
        if (!Array.isArray(list)) corrupt = true;
      } catch (e) {
        corrupt = true;
      }
    }
    if (corrupt) {
      await spillActOverflow(kv, day, event, report);
      return { stored: true, overflow: true, corrupt: true };
    }
    for (var i = 0; i < list.length; i++) {
      if (list[i] && list[i].id === report.id) {
        return { stored: true, dedup: true };
      }
    }
    // Per-device / per-serial / per-distributor queue caps (H-15).
    var same = 0;
    if (event === "generate_request") {
      for (var g = 0; g < list.length; g++) {
        if (list[g] && list[g].distributor === report.distributor) same++;
      }
      if (same >= PER_DISTRIBUTOR_REQUESTS_DAY_CAP) {
        return { limited: true, reason: "distributor rate limited" };
      }
    } else {
      var sameDevice = 0;
      var sameSerial = 0;
      for (var j = 0; j < list.length; j++) {
        if (!list[j]) continue;
        if (list[j].device_id === report.device_id) sameDevice++;
        if (
          report.serial_hash &&
          list[j].serial_hash === report.serial_hash
        ) {
          sameSerial++;
        }
      }
      if (sameDevice >= PER_DEVICE_DAY_CAP) {
        return { limited: true, reason: "device rate limited" };
      }
      if (report.serial_hash && sameSerial >= PER_SERIAL_DAY_CAP) {
        return { limited: true, reason: "serial rate limited" };
      }
    }
    if (list.length >= cap) {
      var spilled = await spillActOverflow(kv, day, event, report);
      if (!spilled) return { limited: true, reason: "queue full" };
      return { stored: true, overflow: true };
    }
    list.push(report);
    try {
      await kv.put(key, JSON.stringify(list), { expirationTtl: ACT_TTL });
      return { stored: true };
    } catch (e) {
      if (attempt === 2) throw e;
      // Re-read fresh and retry (dedup check above prevents a
      // double-append if the put actually landed).
    }
  }
  return { stored: false };
}

// Find one queued report by id (M-24 delivery check, CR-2 dedup).
// Scans the newest `days` days for the given event type (per-type
// keys, overflow keys, and legacy keys). Returns the entry or null.
async function findActReport(kv, id, event, days) {
  var now = new Date();
  for (var d = 0; d < days; d++) {
    var ds = new Date(now.getTime() - d * 86400000)
      .toISOString()
      .slice(0, 10);
    var keys = actKeysForDay(ds, event);
    for (var k = 0; k < keys.length; k++) {
      var raw = await kv.get(keys[k]);
      if (!raw) continue;
      var list;
      try {
        list = JSON.parse(raw);
      } catch (e) {
        continue;
      }
      if (!Array.isArray(list)) continue;
      for (var j = 0; j < list.length; j++) {
        if (list[j] && list[j].id === id) return list[j];
      }
    }
  }
  return null;
}

// Floods (H-15): the overflow keys ARE the flood marker — no extra
// writes. Returns [{date, event, overflow_count}] for every
// overflow key that currently holds entries.
async function readFloods(kv) {
  var out = [];
  var keys = await listAll(kv, "act-overflow:");
  for (var i = 0; i < keys.length; i++) {
    var name = keys[i].name; // act-overflow:<date>:<event>
    var parts = name.split(":");
    if (parts.length !== 3) continue;
    var raw = await kv.get(name);
    if (!raw) continue;
    var list;
    try {
      list = JSON.parse(raw);
    } catch (e) {
      continue;
    }
    if (!Array.isArray(list) || list.length === 0) continue;
    out.push({ date: parts[1], event: parts[2], overflow_count: list.length });
  }
  return out;
}

// --- Distributor registry (CR-2) -------------------------------------------
// The panel pushes distributor-accounts.json via /sync; handleSyncPush
// stores a REDACTED registry copy here (password_hash / private_key
// stripped) for signature verification. The as-pushed file lives
// under lic:distributor-accounts.json (key-gated GET only).
var DIST_ACCTS_KEY = "dist-accts";

async function getDistributorAccounts(kv) {
  var raw = await kv.get(DIST_ACCTS_KEY);
  if (!raw) return null;
  try {
    var obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object" || !Array.isArray(obj.accounts)) {
      return null;
    }
    return obj;
  } catch (e) {
    return null;
  }
}

function distributorSigningKey(account) {
  var k = account.signing_public_key || account.ed25519_public_key || "";
  if (typeof k !== "string" || !HEX64.test(k)) return "";
  return k.toLowerCase();
}

// Canonical generate_request string (CR-2 contract): distributor |
// distributor_name | count | profile | months | tier | timestamp |
// request_id — all as strings, "" for absent optionals.
function generateCanonical(body) {
  var parts = [
    body.distributor,
    body.distributor_name,
    body.count,
    body.profile,
    body.months,
    body.tier,
    body.timestamp,
    body.request_id,
  ];
  return parts
    .map(function (v) {
      return v === undefined || v === null ? "" : String(v);
    })
    .join("|");
}

// Shared distributor authentication for generate_request and the
// generate ack (M-24). Returns {ok:true, account} or
// {ok:false, error}. Failures are 401s: unknown user, suspended,
// distributor mismatch, missing/unusable key, bad signature — and
// legacy unsigned requests (no sig/username) are refused outright.
async function authenticateDistributor(kv, body, canonical) {
  if (typeof body.username !== "string" || !body.username) {
    return { ok: false, error: "missing username" };
  }
  if (typeof body.sig !== "string" || !HEX128.test(body.sig)) {
    return { ok: false, error: "missing signature" };
  }
  var reg = await getDistributorAccounts(kv);
  if (!reg) {
    return { ok: false, error: "distributor registry unavailable" };
  }
  var account = null;
  for (var i = 0; i < reg.accounts.length; i++) {
    var a = reg.accounts[i];
    if (a && a.username === body.username) {
      account = a;
      break;
    }
  }
  if (!account) return { ok: false, error: "unknown distributor user" };
  if (account.suspended) return { ok: false, error: "suspended" };
  if (account.distributor !== body.distributor) {
    return { ok: false, error: "distributor mismatch" };
  }
  var pub = distributorSigningKey(account);
  if (!pub) return { ok: false, error: "no signing key" };
  var good = await ed25519Verify(pub, body.sig, canonical);
  if (!good) return { ok: false, error: "bad signature" };
  return { ok: true, account: account };
}

// --- Per-distributor daily quota (CR-2) -------------------------------------
function quotaKey(distributor, dateStr) {
  return "quota:gen:" + distributor + ":" + dateStr;
}

async function getDailyQuota(kv, distributor, dateStr) {
  var raw = await kv.get(quotaKey(distributor, dateStr));
  var n = parseInt(raw || "0", 10);
  return isNaN(n) || n < 0 ? 0 : n;
}

async function bumpDailyQuota(kv, distributor, dateStr, count) {
  var key = quotaKey(distributor, dateStr);
  for (var attempt = 0; attempt < 3; attempt++) {
    var cur = await getDailyQuota(kv, distributor, dateStr);
    try {
      await kv.put(key, String(cur + count), { expirationTtl: QUOTA_TTL });
      return cur + count;
    } catch (e) {
      if (attempt === 2) throw e;
    }
  }
  return 0;
}

// --- Validators ---------------------------------------------------------------
function validateActivate(body) {
  if (
    typeof body.serial_hash !== "string" ||
    !HEX64.test(body.serial_hash)
  ) {
    return "bad serial_hash";
  }
  if (
    typeof body.device_id !== "string" ||
    !body.device_id ||
    body.device_id.length > 128
  ) {
    return "bad device_id";
  }
  if (typeof body.mac !== "string" || body.mac.length > 64) {
    return "bad mac";
  }
  if (
    typeof body.result !== "string" ||
    !body.result ||
    body.result.length > 64
  ) {
    return "bad result";
  }
  if (
    typeof body.timestamp !== "string" ||
    !ISO_PREFIX.test(body.timestamp) ||
    isNaN(Date.parse(body.timestamp))
  ) {
    return "bad timestamp";
  }
  var fresh = timestampFreshness(body);
  if (fresh) return fresh;
  var e = optString(body, "app", 64) || optString(body, "v", 64) ||
    optString(body, "platform", 64);
  if (e) return e;
  return null;
}

function validatePinReset(body) {
  if (
    typeof body.serial_hash !== "string" ||
    (body.serial_hash !== "" && !HEX64.test(body.serial_hash))
  ) {
    return "bad serial_hash";
  }
  if (
    typeof body.device_id !== "string" ||
    !body.device_id ||
    body.device_id.length > 128
  ) {
    return "bad device_id";
  }
  if (
    body.mac !== undefined &&
    (typeof body.mac !== "string" || body.mac.length > 64)
  ) {
    return "bad mac";
  }
  if (
    typeof body.timestamp !== "string" ||
    !ISO_PREFIX.test(body.timestamp) ||
    isNaN(Date.parse(body.timestamp))
  ) {
    return "bad timestamp";
  }
  var fresh = timestampFreshness(body);
  if (fresh) return fresh;
  var e = optString(body, "app", 64) || optString(body, "v", 64) ||
    optString(body, "platform", 64);
  if (e) return e;
  return null;
}

// M-21: swap reports validate like activate, except serial_hash may
// be "" (admin-activated device with no typed serial — same as PIN
// reset). The player sends {app, v, platform, event:"swap",
// serial_hash, device_id, mac, timestamp} (license.js
// buildSwapReport); a re-send after a wipe carries wiped:true.
function validateSwap(body) {
  if (
    typeof body.serial_hash !== "string" ||
    (body.serial_hash !== "" && !HEX64.test(body.serial_hash))
  ) {
    return "bad serial_hash";
  }
  if (
    typeof body.device_id !== "string" ||
    !body.device_id ||
    body.device_id.length > 128
  ) {
    return "bad device_id";
  }
  if (
    body.mac !== undefined &&
    (typeof body.mac !== "string" || body.mac.length > 64)
  ) {
    return "bad mac";
  }
  if (
    typeof body.timestamp !== "string" ||
    !ISO_PREFIX.test(body.timestamp) ||
    isNaN(Date.parse(body.timestamp))
  ) {
    return "bad timestamp";
  }
  var fresh = timestampFreshness(body);
  if (fresh) return fresh;
  var e = optString(body, "app", 64) || optString(body, "v", 64) ||
    optString(body, "platform", 64);
  if (e) return e;
  return null;
}

// --- distributor generate requests (§4 + §14 CR-2/CR-4/L-19) ---------------
// months is INTEGER 1–120 (this CHANGES the §4 worker rule of 0–120);
// tier ∈ {free, pro}; count INTEGER 1–100; request_id, username and
// sig are required (unsigned/legacy requests are refused in the
// handler's auth step; missing fields fail shape here).
function validateGenerateRequest(body) {
  if (
    typeof body.distributor !== "string" ||
    !body.distributor ||
    body.distributor.length > 64
  ) {
    return "bad distributor";
  }
  if (
    body.distributor_name !== undefined &&
    (typeof body.distributor_name !== "string" ||
      body.distributor_name.length > 64)
  ) {
    return "bad distributor_name";
  }
  if (
    typeof body.count !== "number" ||
    !isFinite(body.count) ||
    Math.floor(body.count) !== body.count ||
    body.count < 1 ||
    body.count > 100
  ) {
    return "bad count";
  }
  if (
    body.profile !== undefined &&
    (typeof body.profile !== "string" || body.profile.length > 64)
  ) {
    return "bad profile";
  }
  if (
    typeof body.months !== "number" ||
    !isFinite(body.months) ||
    Math.floor(body.months) !== body.months ||
    body.months < 1 ||
    body.months > 120
  ) {
    return "bad months";
  }
  if (
    typeof body.tier !== "string" ||
    (body.tier !== "free" && body.tier !== "pro")
  ) {
    return "bad tier";
  }
  if (
    typeof body.request_id !== "string" ||
    !body.request_id ||
    body.request_id.length > 128
  ) {
    return "bad request_id";
  }
  if (
    typeof body.username !== "string" ||
    !body.username ||
    body.username.length > 128
  ) {
    return "bad username";
  }
  if (
    typeof body.sig !== "string" ||
    !body.sig ||
    body.sig.length > 256
  ) {
    return "bad signature";
  }
  if (
    body.device_id !== undefined &&
    (typeof body.device_id !== "string" || body.device_id.length > 128)
  ) {
    return "bad device_id";
  }
  if (
    body.mac !== undefined &&
    (typeof body.mac !== "string" || body.mac.length > 64)
  ) {
    return "bad mac";
  }
  if (
    typeof body.timestamp !== "string" ||
    !ISO_PREFIX.test(body.timestamp) ||
    isNaN(Date.parse(body.timestamp))
  ) {
    return "bad timestamp";
  }
  var fresh = timestampFreshness(body);
  if (fresh) return fresh;
  var e = optString(body, "app", 64) || optString(body, "v", 64) ||
    optString(body, "platform", 64);
  if (e) return e;
  return null;
}

function reportAppFields(body) {
  var out = {};
  if (typeof body.app === "string") out.app = body.app;
  if (typeof body.v === "string") out.version = body.v;
  if (typeof body.platform === "string") out.platform = body.platform;
  return out;
}

async function handleActivate(body, request, env) {
  var err = validateActivate(body);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  var report = {
    id: newReportId(),
    event: "activate",
    serial_hash: body.serial_hash,
    device_id: body.device_id,
    mac: body.mac,
    result: body.result,
    timestamp: body.timestamp,
    received_at: new Date().toISOString(),
    country: countryOf(request),
  };
  var appFields = reportAppFields(body);
  for (var k in appFields) report[k] = appFields[k];
  var res = await appendActReport(env.STATS_KV, report);
  if (res.limited) {
    return json({ ok: false, error: "rate limited" }, 429);
  }
  return json({ ok: true, queued: true, id: report.id });
}

async function handlePinReset(body, request, env) {
  var err = validatePinReset(body);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  var report = {
    id: newReportId(),
    event: "pin_reset_request",
    serial_hash: body.serial_hash,
    device_id: body.device_id,
    mac: typeof body.mac === "string" ? body.mac : "",
    result: "requested",
    timestamp: body.timestamp,
    received_at: new Date().toISOString(),
    country: countryOf(request),
  };
  var appFields = reportAppFields(body);
  for (var k in appFields) report[k] = appFields[k];
  var res = await appendActReport(env.STATS_KV, report);
  if (res.limited) {
    return json({ ok: false, error: "rate limited" }, 429);
  }
  return json({ ok: true, queued: true, id: report.id });
}

async function handleSwap(body, request, env) {
  var err = validateSwap(body);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  var report = {
    id: newReportId(),
    event: "swap",
    serial_hash: body.serial_hash,
    device_id: body.device_id,
    mac: typeof body.mac === "string" ? body.mac : "",
    result: "swapped",
    timestamp: body.timestamp,
    received_at: new Date().toISOString(),
    country: countryOf(request),
  };
  if (body.wiped === true) report.wiped = true;
  var appFields = reportAppFields(body);
  for (var k in appFields) report[k] = appFields[k];
  var res = await appendActReport(env.STATS_KV, report);
  if (res.limited) {
    return json({ ok: false, error: "rate limited" }, 429);
  }
  return json({ ok: true, queued: true, id: report.id });
}

async function handleGenerateRequest(body, request, env) {
  var err = validateGenerateRequest(body);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  var auth = await authenticateDistributor(
    env.STATS_KV,
    body,
    generateCanonical(body)
  );
  if (!auth.ok) {
    return json({ ok: false, error: auth.error }, 401);
  }
  // Idempotent retry: the same request_id never queues (or bills
  // quota) twice.
  var existing = await findActReport(
    env.STATS_KV,
    body.request_id,
    "generate_request",
    7
  );
  if (existing) {
    return json({ ok: true, queued: true, id: body.request_id, dedup: true });
  }
  // Per-distributor daily quota: max 100 serials/day (UTC day).
  var day = todayUTC();
  var used = await getDailyQuota(env.STATS_KV, body.distributor, day);
  if (used + body.count > DAILY_QUOTA_SERIALS) {
    return json(
      {
        ok: false,
        error: "quota exceeded",
        quota_used: used,
        quota_max: DAILY_QUOTA_SERIALS,
      },
      429
    );
  }
  var report = {
    id: body.request_id,
    request_id: body.request_id,
    event: "generate_request",
    serial_hash: "",
    device_id: typeof body.device_id === "string" ? body.device_id : "",
    mac: typeof body.mac === "string" ? body.mac : "",
    distributor: body.distributor,
    distributor_name:
      typeof body.distributor_name === "string" ? body.distributor_name : "",
    username: body.username,
    sig: body.sig,
    count: body.count,
    profile: typeof body.profile === "string" ? body.profile : "",
    months: body.months,
    tier: body.tier,
    result: "requested",
    timestamp: body.timestamp,
    received_at: new Date().toISOString(),
    country: countryOf(request),
  };
  var appFields = reportAppFields(body);
  for (var k in appFields) report[k] = appFields[k];
  var res = await appendActReport(env.STATS_KV, report);
  if (res.limited) {
    return json({ ok: false, error: "rate limited" }, 429);
  }
  await bumpDailyQuota(env.STATS_KV, body.distributor, day, body.count);
  return json({ ok: true, queued: true, id: body.request_id });
}

// --- Encrypted code relay (§4 + §14 M-24) ------------------------------------
function generateKey(requestId) {
  return "gen:" + requestId;
}

function generateAckKey(requestId) {
  return "gen-ack:" + requestId;
}

function generateAuthorized(request, body, env) {
  // Same STATS_KEY as the panel's other authed calls: ?key=, the
  // X-STATS-KEY header, or the key field in the JSON body.
  if (authorized(request, env)) return true;
  if (!env.STATS_KEY) return false;
  return body && body.key === env.STATS_KEY;
}

async function handleGenerateDelivery(request, env) {
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return jsonAuth({ ok: false, error: "bad json" }, 400);
  }
  if (!generateAuthorized(request, body, env)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  if (
    typeof body.request_id !== "string" ||
    !body.request_id ||
    body.request_id.length > 128
  ) {
    return jsonAuth({ ok: false, error: "bad request_id" }, 400);
  }
  if (
    typeof body.distributor !== "string" ||
    !body.distributor ||
    body.distributor.length > 64
  ) {
    return jsonAuth({ ok: false, error: "bad distributor" }, 400);
  }
  if (
    typeof body.ciphertext !== "string" ||
    !body.ciphertext ||
    body.ciphertext.length > 4096
  ) {
    return jsonAuth({ ok: false, error: "bad ciphertext" }, 400);
  }
  // M-24: the request must exist in the generate_request queue and
  // the distributor must match it — a misdirected delivery is
  // refused instead of stored.
  var queued = await findActReport(
    env.STATS_KV,
    body.request_id,
    "generate_request",
    30
  );
  if (!queued) {
    return jsonAuth({ ok: false, error: "unknown request" }, 404);
  }
  if (queued.distributor !== body.distributor) {
    return jsonAuth({ ok: false, error: "distributor mismatch" }, 400);
  }
  var existingRaw = await env.STATS_KV.get(generateKey(body.request_id));
  if (existingRaw) {
    try {
      var existing = JSON.parse(existingRaw);
      if (
        existing &&
        typeof existing === "object" &&
        existing.distributor &&
        existing.distributor !== body.distributor
      ) {
        return jsonAuth({ ok: false, error: "distributor mismatch" }, 400);
      }
    } catch (e) {
      // Corrupt stored delivery: fall through and overwrite it.
    }
  }
  var delivery = {
    request_id: body.request_id,
    distributor: body.distributor,
    ciphertext: body.ciphertext,
    received_at: new Date().toISOString(),
  };
  await env.STATS_KV.put(
    generateKey(body.request_id),
    JSON.stringify(delivery),
    { expirationTtl: GEN_TTL_SECONDS }
  );
  return jsonAuth({ ok: true });
}

async function handleGenerateRead(request, env, requestId) {
  // Public read by design: the ciphertext is a sealed box to the
  // distributor's public key — opaque without his private key —
  // and the request id is an unguessable UUID. 404 until approved.
  if (
    typeof requestId !== "string" ||
    !requestId ||
    requestId.length > 128
  ) {
    return json({ ok: false, error: "not found" }, 404);
  }
  var raw = await env.STATS_KV.get(generateKey(requestId));
  if (!raw) {
    return json({ ok: false, error: "not found" }, 404);
  }
  var stored;
  try {
    stored = JSON.parse(raw);
  } catch (e) {
    return json({ ok: false, error: "not found" }, 404);
  }
  if (!stored || typeof stored !== "object" || !stored.ciphertext) {
    return json({ ok: false, error: "not found" }, 404);
  }
  var out = {
    ok: true,
    request_id: stored.request_id,
    distributor: stored.distributor,
    ciphertext: stored.ciphertext,
    acked: false,
  };
  var ackRaw = await env.STATS_KV.get(generateAckKey(requestId));
  if (ackRaw) {
    try {
      var ack = JSON.parse(ackRaw);
      if (ack && typeof ack === "object") {
        out.acked = true;
        out.acked_at = ack.received_at;
      }
    } catch (e) {}
  }
  return json(out);
}

// M-24: delivery receipt. POST /generate/<request_id>/ack
// {distributor, username, sig} where sig is the Ed25519 hex
// signature over request_id + "|" + distributor, verified against
// the stored accounts file exactly like CR-2.
async function handleGenerateAck(request, env, requestId) {
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return jsonAuth({ ok: false, error: "bad json" }, 400);
  }
  if (
    typeof requestId !== "string" ||
    !requestId ||
    requestId.length > 128
  ) {
    return jsonAuth({ ok: false, error: "not found" }, 404);
  }
  if (
    typeof body.distributor !== "string" ||
    !body.distributor ||
    body.distributor.length > 64
  ) {
    return jsonAuth({ ok: false, error: "bad distributor" }, 400);
  }
  var deliveryRaw = await env.STATS_KV.get(generateKey(requestId));
  if (!deliveryRaw) {
    return jsonAuth({ ok: false, error: "not found" }, 404);
  }
  var delivery;
  try {
    delivery = JSON.parse(deliveryRaw);
  } catch (e) {
    return jsonAuth({ ok: false, error: "not found" }, 404);
  }
  if (!delivery || typeof delivery !== "object" || !delivery.ciphertext) {
    return jsonAuth({ ok: false, error: "not found" }, 404);
  }
  if (delivery.distributor !== body.distributor) {
    return jsonAuth({ ok: false, error: "distributor mismatch" }, 400);
  }
  var auth = await authenticateDistributor(
    env.STATS_KV,
    body,
    requestId + "|" + body.distributor
  );
  if (!auth.ok) {
    return jsonAuth({ ok: false, error: auth.error }, 401);
  }
  await env.STATS_KV.put(
    generateAckKey(requestId),
    JSON.stringify({
      request_id: requestId,
      distributor: body.distributor,
      username: body.username,
      received_at: new Date().toISOString(),
    }),
    { expirationTtl: GEN_ACK_TTL }
  );
  return jsonAuth({ ok: true, acked: true });
}

// --- Heartbeats (§2 + §13 + §14 H-16 / M-20 / COV-1/2/4/5) ------------------
var HB_OPT_FIELDS = ["state", "tier", "version", "platform", "device_name", "mac", "play_kind", "lock_state", "trigger", "offline_since", "current_title", "last_error_at", "activation_attempt_result", "reason", "time_source", "profile_name", "update_version"];
var HB_BOOL_FIELDS = ["playing", "update_available", "maintenance_active", "admin_activated", "app_lock_enabled", "kids_locked"];
var HB_NUM_FIELDS = ["profile_slot", "uptime_s", "days_left", "free_grace_days_left", "daily_limit_remaining_min"];

// §13 (2026-12-07): last_error and activation_attempts accept a flat
// form (string / number) or an object form ({message, at} /
// {count, last_result}); both normalise to the same flat stored
// fields (last_error, last_error_at / activation_attempts,
// activation_attempt_result). They are validated and stored
// explicitly, outside the generic loops above.
function validateS13Field(body, name, flat, objKeys) {
  var v = body[name];
  if (v === undefined || v === null) return null;
  if (flat === "string" && typeof v === "string" && v.length <= 64) {
    return null;
  }
  if (flat === "number") {
    if (
      typeof v === "number" &&
      isFinite(v) &&
      Math.floor(v) === v &&
      v >= 0
    ) {
      return null;
    }
  }
  if (typeof v === "object" && !Array.isArray(v)) {
    var main = v[objKeys[0]];
    var extra = v[objKeys[1]];
    if (flat === "string") {
      if (typeof main !== "string" || main.length > 64) return "bad " + name;
    } else {
      if (
        typeof main !== "number" ||
        !isFinite(main) ||
        Math.floor(main) !== main ||
        main < 0
      ) {
        return "bad " + name;
      }
    }
    if (
      extra !== undefined &&
      extra !== null &&
      (typeof extra !== "string" || extra.length > 64)
    ) {
      return "bad " + name;
    }
    return null;
  }
  return "bad " + name;
}

function validateHeartbeat(body) {
  if (
    typeof body.serial_hash !== "string" ||
    (body.serial_hash !== "" && !HEX64.test(body.serial_hash))
  ) {
    return "bad serial_hash";
  }
  if (
    typeof body.device_id !== "string" ||
    !body.device_id ||
    body.device_id.length > 128
  ) {
    return "bad device_id";
  }
  if (
    typeof body.timestamp !== "string" ||
    !ISO_PREFIX.test(body.timestamp) ||
    isNaN(Date.parse(body.timestamp))
  ) {
    return "bad timestamp";
  }
  var fresh = timestampFreshness(body);
  if (fresh) return fresh;
  // H-16 enums: tier ∈ {free, pro, trial}; state ∈ the 11 states
  // evaluate() emits (license.js). Unknown values are rejected —
  // the panel must never display an attacker-chosen tier/state.
  if (
    body.tier !== undefined &&
    body.tier !== null &&
    (typeof body.tier !== "string" || HB_TIER_ENUM.indexOf(body.tier) === -1)
  ) {
    return "bad tier";
  }
  if (
    body.state !== undefined &&
    body.state !== null &&
    (typeof body.state !== "string" ||
      HB_STATE_ENUM.indexOf(body.state) === -1)
  ) {
    return "bad state";
  }
  for (var i = 0; i < HB_OPT_FIELDS.length; i++) {
    var f = HB_OPT_FIELDS[i];
    if (f === "state" || f === "tier") continue; // enum-checked above
    if (
      body[f] !== undefined &&
      body[f] !== null &&
      (typeof body[f] !== "string" || body[f].length > 64)
    ) {
      return "bad " + f;
    }
  }
  // Extra heartbeat fields (2026-12-07): booleans and finite numbers.
  // Null means "not applicable" and is accepted for every optional
  // field (the player sends offline_since/profile_slot as null);
  // nulls are never stored.
  for (var j = 0; j < HB_BOOL_FIELDS.length; j++) {
    var bf = HB_BOOL_FIELDS[j];
    if (
      body[bf] !== undefined &&
      body[bf] !== null &&
      typeof body[bf] !== "boolean"
    ) {
      return "bad " + bf;
    }
  }
  // H-16 ranges: profile_slot integer ≥ 0; uptime_s, days_left,
  // free_grace_days_left, daily_limit_remaining_min finite ≥ 0 —
  // except days_left, which allows -1: the player's unlimited-admin
  // sentinel (evaluate() emits days_left -1 when the admin record
  // has no valid_until, license.js:1876).
  var nerr =
    numCheck(body, "profile_slot", 0, true) ||
    numCheck(body, "uptime_s", 0, false) ||
    numCheck(body, "days_left", -1, false) ||
    numCheck(body, "free_grace_days_left", 0, false) ||
    numCheck(body, "daily_limit_remaining_min", 0, false);
  if (nerr) return nerr;
  // COV-1: events — capped string array, max 20 entries, each ≤64.
  if (body.events !== undefined && body.events !== null) {
    if (!Array.isArray(body.events) || body.events.length > 20) {
      return "bad events";
    }
    for (var e = 0; e < body.events.length; e++) {
      if (
        typeof body.events[e] !== "string" ||
        body.events[e].length > 64
      ) {
        return "bad events";
      }
    }
  }
  // §13 fields: flat form or object form (see validateS13Field).
  var s13err = validateS13Field(body, "last_error", "string", [
    "message",
    "at",
  ]);
  if (s13err) return s13err;
  s13err = validateS13Field(body, "activation_attempts", "number", [
    "count",
    "last_result",
  ]);
  if (s13err) return s13err;
  return null;
}

function heartbeatKey(serialHash, deviceId) {
  return "hb:" + serialHash + ":" + deviceId;
}

async function handleHeartbeat(body, request, env) {
  var err = validateHeartbeat(body);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  var key = heartbeatKey(body.serial_hash, body.device_id);
  // H-1 (1 beat/min per device, server time) + H-16 (ignore beats
  // whose last_seen is older than the stored one). One extra read
  // per beat; reads are the cheap half of the budget.
  var storedRaw = await env.STATS_KV.get(key);
  if (storedRaw) {
    var stored = null;
    try {
      stored = JSON.parse(storedRaw);
    } catch (e) {
      stored = null;
    }
    if (stored && typeof stored === "object") {
      if (stored.received_at) {
        var lastMs = Date.parse(stored.received_at);
        if (
          !isNaN(lastMs) &&
          Date.now() - lastMs < HB_MIN_INTERVAL_MS
        ) {
          return json({ ok: false, error: "rate limited" }, 429);
        }
      }
      if (
        typeof stored.last_seen === "string" &&
        body.timestamp < stored.last_seen
      ) {
        return json({ ok: true, stale: true });
      }
    }
  }
  var rec = {
    serial_hash: body.serial_hash,
    device_id: body.device_id,
    last_seen: body.timestamp,
    received_at: new Date().toISOString(),
    country: countryOf(request),
  };
  for (var i = 0; i < HB_OPT_FIELDS.length; i++) {
    var f = HB_OPT_FIELDS[i];
    if (typeof body[f] === "string") rec[f] = body[f];
  }
  for (var j = 0; j < HB_BOOL_FIELDS.length; j++) {
    var bf = HB_BOOL_FIELDS[j];
    if (typeof body[bf] === "boolean") rec[bf] = body[bf];
  }
  for (var k = 0; k < HB_NUM_FIELDS.length; k++) {
    var nf = HB_NUM_FIELDS[k];
    if (typeof body[nf] === "number" && isFinite(body[nf])) rec[nf] = body[nf];
  }
  // COV-1: state-change event trail (capped string array).
  if (Array.isArray(body.events)) {
    rec.events = body.events.slice(0, 20);
  }
  // §13: normalise the flat/object forms to the same flat fields.
  // last_error: string, or {message, at}.
  if (typeof body.last_error === "string") {
    rec.last_error = body.last_error;
  } else if (
    typeof body.last_error === "object" &&
    body.last_error !== null &&
    !Array.isArray(body.last_error)
  ) {
    if (typeof body.last_error.message === "string") {
      rec.last_error = body.last_error.message;
    }
    if (typeof body.last_error.at === "string") {
      rec.last_error_at = body.last_error.at;
    }
  }
  // activation_attempts: number, or {count, last_result}.
  if (typeof body.activation_attempts === "number" && isFinite(body.activation_attempts)) {
    rec.activation_attempts = body.activation_attempts;
  } else if (
    typeof body.activation_attempts === "object" &&
    body.activation_attempts !== null &&
    !Array.isArray(body.activation_attempts)
  ) {
    if (
      typeof body.activation_attempts.count === "number" &&
      isFinite(body.activation_attempts.count)
    ) {
      rec.activation_attempts = body.activation_attempts.count;
    }
    if (typeof body.activation_attempts.last_result === "string") {
      rec.activation_attempt_result = body.activation_attempts.last_result;
    }
  }
  // The player sends its app version as "v", not "version" — map
  // it so the panel's devices list can show the version.
  if (typeof body.v === "string" && body.v.length <= 64) {
    rec.version = body.v;
  }
  // One KV write per beat. Telemetry only — never proof of entitlement.
  await env.STATS_KV.put(key, JSON.stringify(rec), {
    expirationTtl: HB_TTL,
  });
  return json({ ok: true });
}

async function handleHeartbeats(request, env) {
  if (!authorized(request, env)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  var url = new URL(request.url);
  var limitRaw = parseInt(url.searchParams.get("limit") || "", 10);
  var limit = isNaN(limitRaw) || limitRaw < 1 ? 100 : Math.min(limitRaw, 500);
  // The cursor here is the opaque KV list cursor from a previous
  // page (NOT the numeric offset used by /activations and /stats).
  var cursor = url.searchParams.get("cursor") || undefined;
  var kv = env.STATS_KV;
  // KV-native pagination: one list() page, then one read per key on
  // the page. A forged flood of hb: keys can no longer make one
  // panel refresh cost unbounded reads.
  var listed = await kv.list({
    prefix: "hb:",
    limit: limit,
    cursor: cursor,
  });
  var all = [];
  var keys = listed.keys || [];
  for (var i = 0; i < keys.length; i++) {
    var raw = await kv.get(keys[i].name);
    if (!raw) continue;
    var rec;
    try {
      rec = JSON.parse(raw);
    } catch (e) {
      continue;
    }
    if (!rec || typeof rec !== "object") continue;
    all.push(rec);
  }
  all.sort(function (a, b) {
    var ra = a.last_seen || "";
    var rb = b.last_seen || "";
    if (ra < rb) return 1;
    if (ra > rb) return -1;
    return 0;
  });
  // The KV list cursor is opaque; the panel passes it back verbatim.
  // The mock KV in tests returns list_complete:true, so next_cursor
  // is null there. NOTE: pages are key-ordered slices sorted by
  // last_seen within the page — for a globally newest-first list
  // the panel should request a large limit.
  var nextCursor = null;
  if (!listed.list_complete && listed.cursor) {
    nextCursor = listed.cursor;
  }
  return jsonAuth({ ok: true, heartbeats: all, next_cursor: nextCursor });
}

// --- /sync live channel -----------------------------------------------------
// The panel pushes a license file's content + a monotonic version after
// every successful GitHub publish; the player polls GET /sync (version
// vector) and pulls changed files via GET /sync/<name>. GitHub stays the
// source of truth; the worker never verifies signatures — the signature
// lives inside the content and the player verifies it.
var SYNC_NAME = /^[a-z0-9][a-z0-9_-]*\.json$/i;
var SYNC_MAX_CONTENT_CHARS = 1000000;

// L-20 allowlist: exactly the player's LICENSE_FILES (license.js) —
// nothing else is servable or pushable on /sync. The panel's
// lic.FILES carries more names (features.json, swaps.json,
// playlists.json, updates.json, messages.json, app-locks.json,
// password-resets.json, referrals.json, payments.json); pushes of
// those now get 400 "name not allowed" — the GitHub publish itself
// is unaffected (the /sync push is best-effort there) and the player
// never polled them via the worker anyway.
var SYNC_ALLOWLIST = [
  "kill-switch.json", "serials.json", "revoked.json",
  "free-period.json", "activations.json", "banned-macs.json",
  "banned.json", "suspended.json", "programs.json",
  "remote-config.json", "prices.json", "resets.json", "locks.json",
  "contact.json", "announcements.json", "maintenance.json",
  "unlocks.json",
];
var DIST_ACCTS_NAME = "distributor-accounts.json";

function syncKey(name) {
  return "lic:" + name.toLowerCase();
}

// The version vector lives in ONE key ("lic:__versions" → {name:
// version}), updated on every push. GET /sync reads that single key
// (1 KV read, 0 lists): the player polls it every 15 s, and a
// list() per poll would burn the free tier's 1,000 lists/day with a
// single device. Pushes are rare, so the extra read+write per push
// costs nothing. The vector value is a plain map, so a list-based
// reader would skip it (no .name field).
var SYNC_VECTOR_KEY = "lic:__versions";

// CR-1 worker half: shape-validate content per file name. Only
// shapes pinned from evidence are enforced strictly; every other
// allowlisted name is validated as a JSON object only (the panel's
// exact top-level shape for those files was not pinned — see the
// build report). distributor-accounts.json is validated strictly
// (the panel's distributor_accounts_payload shape).
function validateSyncContent(name, content) {
  if (name === "serials.json") {
    // Conservative: when the serials key is present it must be a
    // plain object (the panel always publishes {"serials": {...}});
    // an absent key is still a JSON object and is not rejected.
    if (
      content.serials !== undefined &&
      (typeof content.serials !== "object" ||
        content.serials === null ||
        Array.isArray(content.serials))
    ) {
      return "bad content: serials must be an object";
    }
    return null;
  }
  if (name === DIST_ACCTS_NAME) {
    if (!Array.isArray(content.accounts)) {
      return "bad content: accounts must be an array";
    }
    for (var i = 0; i < content.accounts.length; i++) {
      var a = content.accounts[i];
      if (
        !a ||
        typeof a !== "object" ||
        typeof a.username !== "string" ||
        !a.username ||
        typeof a.distributor !== "string" ||
        !a.distributor
      ) {
        return "bad content: account must have username and distributor";
      }
    }
    return null;
  }
  // All other allowlisted names: JSON object only (shape uncertain).
  return null;
}

// Redacted registry copy for CR-2: username, distributor, suspended
// flag, signing key only. password_hash / private_key / perms never
// reach the registry. Returns {registry, stripped} where stripped
// counts entries that carried a password_hash.
function redactDistributorAccounts(content) {
  var accounts = [];
  var stripped = 0;
  for (var i = 0; i < content.accounts.length; i++) {
    var a = content.accounts[i];
    if (a.password_hash) stripped++;
    accounts.push({
      username: a.username,
      distributor: a.distributor,
      suspended: !!a.suspended,
      signing_public_key:
        typeof a.signing_public_key === "string"
          ? a.signing_public_key
          : typeof a.ed25519_public_key === "string"
            ? a.ed25519_public_key
            : "",
    });
  }
  return {
    registry: {
      accounts: accounts,
      updated_at: content.updated_at || "",
    },
    stripped: stripped,
  };
}

function syncAuthorized(request, env, body) {
  if (!env.STATS_KEY) return false;
  if (body && typeof body.key === "string" && body.key === env.STATS_KEY) {
    return true;
  }
  var url = new URL(request.url);
  if (url.searchParams.get("key") === env.STATS_KEY) return true;
  try {
    if (request.headers.get("X-STATS-KEY") === env.STATS_KEY) return true;
  } catch (e) {}
  return false;
}

async function putWithRetry(kv, key, value, options) {
  for (var attempt = 0; attempt < 3; attempt++) {
    try {
      await kv.put(key, value, options);
      return true;
    } catch (e) {
      if (attempt === 2) throw e;
    }
  }
  return false;
}

async function handleSyncPush(request, env) {
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return jsonAuth({ ok: false, error: "bad json" }, 400);
  }
  if (!syncAuthorized(request, env, body)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  if (typeof body.name !== "string" || !SYNC_NAME.test(body.name)) {
    return jsonAuth({ ok: false, error: "bad name" }, 400);
  }
  var name = body.name.toLowerCase();
  // L-20: only the allowlist (+ distributor-accounts.json, handled
  // below) may be pushed. Anything else is refused, never stored.
  var isDistAccts = name === DIST_ACCTS_NAME;
  if (!isDistAccts && SYNC_ALLOWLIST.indexOf(name) === -1) {
    return jsonAuth({ ok: false, error: "name not allowed" }, 400);
  }
  if (
    typeof body.version !== "number" ||
    !Number.isInteger(body.version) ||
    body.version < 1
  ) {
    return jsonAuth({ ok: false, error: "bad version" }, 400);
  }
  if (
    !body.content ||
    typeof body.content !== "object" ||
    Array.isArray(body.content)
  ) {
    return jsonAuth({ ok: false, error: "bad content" }, 400);
  }
  var contentStr = JSON.stringify(body.content);
  if (contentStr.length > SYNC_MAX_CONTENT_CHARS) {
    return jsonAuth({ ok: false, error: "content too large" }, 400);
  }
  // CR-1: shape per file name.
  var shapeErr = validateSyncContent(name, body.content);
  if (shapeErr) {
    return jsonAuth({ ok: false, error: shapeErr }, 400);
  }
  var kv = env.STATS_KV;
  var key = syncKey(name);
  var raw = await kv.get(key);
  if (raw) {
    var stored;
    try {
      stored = JSON.parse(raw);
    } catch (e) {
      // M-23: corrupt stored data is REJECTED, never "any version OK".
      return jsonAuth({ ok: false, error: "corrupt stored data" }, 400);
    }
    if (
      stored &&
      typeof stored.version === "number" &&
      body.version <= stored.version
    ) {
      return jsonAuth({ ok: false, error: "stale version" }, 400);
    }
  }
  await kv.put(
    key,
    JSON.stringify({
      name: name,
      version: body.version,
      updated_at: new Date().toISOString(),
      content: body.content,
    })
  );
  if (isDistAccts) {
    // Registry for CR-2 (redacted) + as-pushed copy for the
    // key-gated GET. NOT added to the player version vector.
    var redacted = redactDistributorAccounts(body.content);
    await putWithRetry(
      kv,
      DIST_ACCTS_KEY,
      JSON.stringify(redacted.registry)
    );
    return jsonAuth({
      ok: true,
      name: name,
      version: body.version,
      accounts_stored: redacted.registry.accounts.length,
      stripped_password_hashes: redacted.stripped,
    });
  }
  // Keep the single-key version vector in step with the file.
  // Retried with a fresh re-read (M-23): a throw here used to
  // surface as a 500 while the file version was already stored,
  // leaving the panel's retry stuck on "stale version" — the panel
  // retries with a bumped version, and the vector write itself is
  // now retried first.
  for (var attempt = 0; attempt < 3; attempt++) {
    var vector = {};
    try {
      vector = JSON.parse((await kv.get(SYNC_VECTOR_KEY)) || "{}");
    } catch (e) {
      vector = {};
    }
    if (!vector || typeof vector !== "object" || Array.isArray(vector)) {
      vector = {};
    }
    vector[name] = body.version;
    try {
      await kv.put(SYNC_VECTOR_KEY, JSON.stringify(vector));
      break;
    } catch (e) {
      if (attempt === 2) throw e;
    }
  }
  return jsonAuth({ ok: true, name: name, version: body.version });
}

async function handleSyncVector(request, env) {
  var kv = env.STATS_KV;
  var versions = {};
  var raw = await kv.get(SYNC_VECTOR_KEY);
  if (raw) {
    try {
      var vector = JSON.parse(raw);
      if (vector && typeof vector === "object" && !Array.isArray(vector)) {
        Object.keys(vector).forEach(function (n) {
          var v = vector[n];
          // Only allowlisted player files are ever served; stale
          // vector entries for other names are filtered out.
          if (
            SYNC_ALLOWLIST.indexOf(n) !== -1 &&
            typeof v === "number" &&
            isFinite(v)
          ) {
            versions[n] = v;
          }
        });
      }
    } catch (e) {
      versions = {};
    }
  }
  return json({ ok: true, versions: versions });
}

async function handleSyncFile(request, env, name) {
  if (!SYNC_NAME.test(name)) {
    return json({ ok: false, error: "bad name" }, 400);
  }
  var lower = name.toLowerCase();
  // L-20: distributor-accounts.json is NOT publicly servable — it
  // carries password hashes as published today. STATS_KEY holders
  // get the as-pushed copy; everyone else gets a plain 404.
  if (lower === DIST_ACCTS_NAME) {
    if (!authorized(request, env)) {
      return json({ ok: false, error: "not found" }, 404);
    }
    var rawAccts = await env.STATS_KV.get(syncKey(lower));
    if (!rawAccts) {
      return jsonAuth({ ok: false, error: "not found" }, 404);
    }
    var storedAccts;
    try {
      storedAccts = JSON.parse(rawAccts);
    } catch (e) {
      return jsonAuth({ ok: false, error: "not found" }, 404);
    }
    if (!storedAccts || typeof storedAccts !== "object" || !storedAccts.content) {
      return jsonAuth({ ok: false, error: "not found" }, 404);
    }
    return jsonAuth({
      ok: true,
      name: storedAccts.name,
      version: storedAccts.version,
      updated_at: storedAccts.updated_at,
      content: storedAccts.content,
    });
  }
  if (SYNC_ALLOWLIST.indexOf(lower) === -1) {
    return json({ ok: false, error: "not found" }, 404);
  }
  var raw = await env.STATS_KV.get(syncKey(lower));
  if (!raw) {
    return json({ ok: false, error: "not found" }, 404);
  }
  var stored;
  try {
    stored = JSON.parse(raw);
  } catch (e) {
    return json({ ok: false, error: "not found" }, 404);
  }
  if (!stored || typeof stored !== "object" || !stored.content) {
    return json({ ok: false, error: "not found" }, 404);
  }
  return json({
    ok: true,
    name: stored.name,
    version: stored.version,
    updated_at: stored.updated_at,
    content: stored.content,
  });
}

async function handlePing(request, env) {
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return json({ ok: false, error: "bad json" }, 400);
  }
  var event = body && body.event;
  if (event === "activate") {
    return await handleActivate(body, request, env);
  }
  if (event === "pin_reset_request") {
    return await handlePinReset(body, request, env);
  }
  if (event === "generate_request") {
    return await handleGenerateRequest(body, request, env);
  }
  if (event === "swap") {
    return await handleSwap(body, request, env);
  }
  if (event === "heartbeat") {
    return await handleHeartbeat(body, request, env);
  }
  var id = body && body.id;
  if (event !== "install" && event !== "open") {
    return json({ ok: false, error: "bad event" }, 400);
  }
  if (typeof id !== "string" || !id || id.length > 64) {
    return json({ ok: false, error: "bad id" }, 400);
  }
  var cc = countryOf(request);
  var kv = env.STATS_KV;
  var day = todayUTC();
  // De-dupe FIRST: install once per id, open once per id per day.
  // A repeat costs nothing (1 read, 0 writes), so it must neither
  // consume IP budget nor be limited.
  var markKey = event === "install"
    ? "seen:i:" + id
    : "seen:o:" + id + ":" + day;
  if (await kv.get(markKey)) {
    return json({ ok: true, counted: false });
  }
  // H-1: max 20 counted installs/opens per IP/day.
  var ip = clientIp(request);
  var rlKey = ip ? "rl:ip:" + ip + ":" + day : null;
  var rlUsed = 0;
  if (rlKey) {
    rlUsed = parseInt((await kv.get(rlKey)) || "0", 10) || 0;
    if (rlUsed >= IP_INSTALL_OPEN_PER_DAY) {
      return json({ ok: false, error: "rate limited" }, 429);
    }
  }
  await kv.put(
    markKey,
    "1",
    { expirationTtl: event === "install" ? SEEN_INSTALL_TTL : SEEN_OPEN_TTL }
  );
  await bump(kv, dayKey(day, event, cc));
  await bump(kv, totKey(event, cc));
  if (rlKey) {
    await kv.put(rlKey, String(rlUsed + 1), { expirationTtl: RL_IP_TTL });
  }
  return json({ ok: true, counted: true });
}

async function listAll(kv, prefix) {
  // KV list() returns up to 1000 keys per call; page until done.
  var out = [];
  var cursor = undefined;
  for (var i = 0; i < 50; i++) {
    var page = await kv.list({ prefix: prefix, cursor: cursor });
    out = out.concat(page.keys);
    if (page.list_complete) break;
    cursor = page.cursor;
    if (!cursor) break;
  }
  return out;
}

function authorized(request, env) {
  // The panel (YZ Control v1.0.16) sends STATS_KEY as the
  // X-STATS-KEY header, NOT as ?key= — accept both, or the
  // panel's /activations and /heartbeats reads 401.
  // L-17: ?key= is KEPT during the migration window (the panel
  // switches to header auth in this same build); it is not removed
  // yet.
  if (!env.STATS_KEY) return false;
  var url = new URL(request.url);
  if (url.searchParams.get("key") === env.STATS_KEY) return true;
  try {
    if (request.headers.get("X-STATS-KEY") === env.STATS_KEY) return true;
  } catch (e) {}
  return false;
}

var STATS_CACHE_KEY = "stats:cache";

async function handleStats(request, env) {
  if (!authorized(request, env)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  var url = new URL(request.url);
  var page = parsePagination(url, 50, 200);
  var days = parseDaysParam(url, 14, 30);
  var kv = env.STATS_KV;
  // M-22: /stats is cached 5 min in KV — the uncached computation
  // costs ~15 lists + hundreds of reads per call.
  var agg = null;
  var cached = await kv.get(STATS_CACHE_KEY);
  if (cached) {
    try {
      var parsed = JSON.parse(cached);
      if (parsed && typeof parsed === "object") agg = parsed;
    } catch (e) {
      agg = null;
    }
  }
  if (!agg) {
    var totals = { install: 0, open: 0 };
    var byCountry = {};
    var totKeys = await listAll(kv, "tot:");
    for (var i = 0; i < totKeys.length; i++) {
      var name = totKeys[i].name; // tot:<event>:<CC>
      var parts = name.split(":");
      if (parts.length !== 3) continue;
      var ev = parts[1];
      var cc = parts[2];
      var n = parseInt((await kv.get(name)) || "0", 10) || 0;
      if (ev !== "install" && ev !== "open") continue;
      totals[ev] += n;
      byCountry[cc] = byCountry[cc] || { install: 0, open: 0 };
      byCountry[cc][ev] += n;
    }
    // Last 30 days (sliced to `days` at serve time), oldest first.
    var byDay = [];
    var now = new Date();
    for (var d = 29; d >= 0; d--) {
      var dt = new Date(now.getTime() - d * 86400000);
      var ds = dt.toISOString().slice(0, 10);
      var row = { date: ds, install: 0, open: 0 };
      var dayKeys = await listAll(kv, "day:" + ds + ":");
      for (var j = 0; j < dayKeys.length; j++) {
        var dn = dayKeys[j].name; // day:<date>:<event>:<CC>
        var dp = dn.split(":");
        if (dp.length !== 4) continue;
        var dev = dp[2];
        if (dev !== "install" && dev !== "open") continue;
        row[dev] += parseInt((await kv.get(dn)) || "0", 10) || 0;
      }
      byDay.push(row);
    }
    var countries = Object.keys(byCountry)
      .map(function (cc) {
        return {
          country: cc,
          install: byCountry[cc].install,
          open: byCountry[cc].open,
        };
      })
      .sort(function (a, b) {
        return b.install + b.open - (a.install + a.open);
      });
    agg = { totals: totals, by_country: countries, by_day: byDay };
    try {
      await kv.put(STATS_CACHE_KEY, JSON.stringify(agg), {
        expirationTtl: STATS_CACHE_TTL,
      });
    } catch (e) {
      // Cache write failure must not fail the read.
    }
  }
  var countriesPage = agg.by_country.slice(page.cursor, page.cursor + page.limit);
  var nextCursor =
    page.cursor + page.limit < agg.by_country.length
      ? String(page.cursor + page.limit)
      : null;
  var byDay = agg.by_day.slice(Math.max(0, agg.by_day.length - days));
  var floods = await readFloods(kv);
  return jsonAuth({
    ok: true,
    totals: agg.totals,
    by_country: countriesPage,
    by_day: byDay,
    next_cursor: nextCursor,
    floods: floods,
  });
}

async function handleActivations(request, env) {
  if (!authorized(request, env)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  var url = new URL(request.url);
  var page = parsePagination(url, 100, 500);
  var days = parseDaysParam(url, 30, 30);
  var eventFilter = url.searchParams.get("event") || "";
  if (eventFilter && ACT_EVENTS.indexOf(eventFilter) === -1) {
    return jsonAuth({ ok: false, error: "bad event" }, 400);
  }
  var kv = env.STATS_KV;
  // M-22: newest days first, stop scanning once the page is full —
  // a quiet queue still scans at most `days` day-keys, and a busy
  // one usually stops after today. Legacy keys (pre-§14 shared
  // queue) are read too; their entries carry their own event field
  // (activate reports have none — they count as "activate").
  var all = [];
  var now = new Date();
  for (var d = 0; d < days; d++) {
    var dt = new Date(now.getTime() - d * 86400000);
    var ds = dt.toISOString().slice(0, 10);
    var keys = actKeysForDay(ds, eventFilter || undefined);
    for (var k = 0; k < keys.length; k++) {
      var raw = await kv.get(keys[k]);
      if (!raw) continue;
      var list;
      try {
        list = JSON.parse(raw);
      } catch (e) {
        continue;
      }
      if (!Array.isArray(list)) continue;
      for (var j = 0; j < list.length; j++) {
        var item = list[j];
        if (!item || typeof item !== "object") continue;
        var ev = item.event || "activate";
        if (eventFilter && ev !== eventFilter) continue;
        if (isOverflowKey(keys[k])) item = Object.assign({}, item, { overflow: true });
        all.push(item);
      }
    }
    // Collect ONE entry past the page: that makes hasMore exact
    // (an exactly-full page would otherwise need a blind extra call
    // to prove nothing more exists).
    if (all.length > page.cursor + page.limit) break;
  }
  // Newest first by received_at (fallback: timestamp). Reverse first so
  // reports sharing the same received_at millisecond still come out
  // newest-first (stable sort keeps the reversed insertion order).
  all.reverse();
  all.sort(function (a, b) {
    var ra = a.received_at || a.timestamp || "";
    var rb = b.received_at || b.timestamp || "";
    if (ra < rb) return 1;
    if (ra > rb) return -1;
    return 0;
  });
  var slice = all.slice(page.cursor, page.cursor + page.limit);
  var hasMore = all.length > page.cursor + page.limit;
  var floods = await readFloods(kv);
  return jsonAuth({
    ok: true,
    activations: slice,
    next_cursor: hasMore ? String(page.cursor + page.limit) : null,
    floods: floods,
  });
}

// --- Parental rules ----------------------------------------------------------
// H-17: NO CHANGE in §14. The endpoint stays for back-compat until
// the player switches to the panel-signed parental file (player
// builder's item). Keyed by serial_hash (SHA-256 of the serial).
// The serial itself is the authentication: whoever knows the serial
// can compute its hash, exactly like activation. The worker cannot
// verify the serial itself, it only sees the hash — no additional
// auth is possible on the worker without the panel's signing key.
// A leaked serial lets its holder change the rules, same as
// activation itself.
var PARENTAL_FIELDS = ["kids_locked", "daily_limit_minutes", "blocked_sections"];

function parentalKey(hash) {
  return "parental:" + hash;
}

function validateParentalRules(rules) {
  if (!rules || typeof rules !== "object" || Array.isArray(rules)) {
    return "bad rules";
  }
  for (var k in rules) {
    if (PARENTAL_FIELDS.indexOf(k) === -1) {
      return "unknown rule field";
    }
  }
  if ("kids_locked" in rules && typeof rules.kids_locked !== "boolean") {
    return "bad kids_locked";
  }
  if ("daily_limit_minutes" in rules) {
    var m = rules.daily_limit_minutes;
    if (m !== null && (!Number.isInteger(m) || m < 0 || m > 1440)) {
      return "bad daily_limit_minutes";
    }
  }
  if ("blocked_sections" in rules) {
    var s = rules.blocked_sections;
    if (!Array.isArray(s) || s.length > 20) {
      return "bad blocked_sections";
    }
    for (var i = 0; i < s.length; i++) {
      if (typeof s[i] !== "string" || s[i].length > 64) {
        return "bad blocked_sections";
      }
    }
  }
  return null;
}

async function handleParentalSave(request, env) {
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return json({ ok: false, error: "bad json" }, 400);
  }
  if (
    typeof body.serial_hash !== "string" ||
    !HEX64.test(body.serial_hash)
  ) {
    return json({ ok: false, error: "bad serial_hash" }, 400);
  }
  var err = validateParentalRules(body.rules);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  // One KV write per save. Stores exactly the validated fields sent.
  // Parental keys stay persistent by design (M-25).
  await env.STATS_KV.put(
    parentalKey(body.serial_hash),
    JSON.stringify({ rules: body.rules, updated_at: new Date().toISOString() })
  );
  return json({ ok: true });
}

async function handleParentalRead(request, env) {
  var url = new URL(request.url);
  var hash = url.searchParams.get("hash") || "";
  if (!HEX64.test(hash)) {
    return json({ ok: false, error: "bad serial_hash" }, 400);
  }
  var raw = await env.STATS_KV.get(parentalKey(hash));
  if (!raw) {
    return json({ ok: true, rules: null });
  }
  var stored;
  try {
    stored = JSON.parse(raw);
  } catch (e) {
    return json({ ok: true, rules: null });
  }
  if (
    !stored ||
    typeof stored !== "object" ||
    !stored.rules ||
    typeof stored.rules !== "object"
  ) {
    return json({ ok: true, rules: null });
  }
  return json({ ok: true, rules: stored.rules });
}

async function handleActivationsAck(request, env) {
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return jsonAuth({ ok: false, error: "bad json" }, 400);
  }
  if (!env.STATS_KEY) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  var keyOk = body.key === env.STATS_KEY;
  if (!keyOk) {
    try {
      keyOk = request.headers.get("X-STATS-KEY") === env.STATS_KEY;
    } catch (e) {}
  }
  if (!keyOk) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  if (!Array.isArray(body.ids)) {
    return jsonAuth({ ok: false, error: "bad ids" }, 400);
  }
  // L-18: ids capped at 500.
  if (body.ids.length > ACK_MAX_IDS) {
    return jsonAuth({ ok: false, error: "too many ids" }, 400);
  }
  // L-18: optional event filter — only entries of that type are
  // acked (entries without an event field count as "activate").
  var eventFilter = body.event;
  if (
    eventFilter !== undefined &&
    eventFilter !== null &&
    ACT_EVENTS.indexOf(eventFilter) === -1
  ) {
    return jsonAuth({ ok: false, error: "bad event" }, 400);
  }
  // M-22: scope the scan to named days when given (["YYYY-MM-DD",
  // ...], max 30); default is the last 7 days — never "all act:
  // keys" as before.
  var dayList = null;
  if (body.days !== undefined && body.days !== null) {
    if (
      !Array.isArray(body.days) ||
      body.days.length === 0 ||
      body.days.length > 30
    ) {
      return jsonAuth({ ok: false, error: "bad days" }, 400);
    }
    for (var di = 0; di < body.days.length; di++) {
      if (
        typeof body.days[di] !== "string" ||
        !DATE_ONLY.test(body.days[di])
      ) {
        return jsonAuth({ ok: false, error: "bad days" }, 400);
      }
    }
    dayList = body.days.slice();
  } else {
    dayList = [];
    var now = new Date();
    for (var d = 0; d < 7; d++) {
      dayList.push(
        new Date(now.getTime() - d * 86400000).toISOString().slice(0, 10)
      );
    }
  }
  var want = {};
  for (var i = 0; i < body.ids.length; i++) {
    if (typeof body.ids[i] === "string") want[body.ids[i]] = true;
  }
  var kv = env.STATS_KV;
  var acked = 0;
  for (var k = 0; k < dayList.length; k++) {
    var keys = actKeysForDay(dayList[k], eventFilter || undefined);
    for (var ki = 0; ki < keys.length; ki++) {
      var name = keys[ki];
      var raw = await kv.get(name);
      if (!raw) continue;
      var list;
      try {
        list = JSON.parse(raw);
      } catch (e) {
        continue;
      }
      if (!Array.isArray(list)) continue;
      var kept = [];
      for (var j = 0; j < list.length; j++) {
        var item = list[j];
        if (!item || typeof item !== "object") {
          kept.push(item);
          continue;
        }
        var ev = item.event || "activate";
        if (want[item.id] && (!eventFilter || ev === eventFilter)) {
          acked++;
        } else {
          kept.push(item);
        }
      }
      if (kept.length !== list.length) {
        // One write per affected day key only; the rewrite carries
        // the 35-day TTL (M-25).
        await kv.put(name, JSON.stringify(kept), { expirationTtl: ACT_TTL });
      }
    }
  }
  return jsonAuth({ ok: true, acked: acked });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-headers": "content-type",
      }});
    }
    var url = new URL(request.url);
    try {
      if (url.pathname === "/ping" && request.method === "POST") {
        return await handlePing(request, env);
      }
      if (url.pathname === "/stats" && request.method === "GET") {
        return await handleStats(request, env);
      }
      if (url.pathname === "/activations" && request.method === "GET") {
        return await handleActivations(request, env);
      }
      if (url.pathname === "/heartbeats" && request.method === "GET") {
        return await handleHeartbeats(request, env);
      }
      if (url.pathname === "/sync" && request.method === "POST") {
        return await handleSyncPush(request, env);
      }
      if (url.pathname === "/sync" && request.method === "GET") {
        return await handleSyncVector(request, env);
      }
      if (
        url.pathname.startsWith("/sync/") &&
        request.method === "GET"
      ) {
        return await handleSyncFile(
          request,
          env,
          decodeURIComponent(url.pathname.slice("/sync/".length))
        );
      }
      if (url.pathname === "/activations/ack" && request.method === "POST") {
        return await handleActivationsAck(request, env);
      }
      if (url.pathname === "/generate" && request.method === "POST") {
        return await handleGenerateDelivery(request, env);
      }
      if (
        url.pathname.startsWith("/generate/") &&
        request.method === "POST" &&
        url.pathname.endsWith("/ack")
      ) {
        return await handleGenerateAck(
          request,
          env,
          decodeURIComponent(
            url.pathname.slice("/generate/".length, -"/ack".length)
          )
        );
      }
      if (
        url.pathname.startsWith("/generate/") &&
        request.method === "GET"
      ) {
        return await handleGenerateRead(
          request,
          env,
          decodeURIComponent(url.pathname.slice("/generate/".length))
        );
      }
      if (url.pathname === "/parental" && request.method === "POST") {
        return await handleParentalSave(request, env);
      }
      if (url.pathname === "/parental" && request.method === "GET") {
        return await handleParentalRead(request, env);
      }
      return json({ ok: false, error: "not found" }, 404);
    } catch (e) {
      return json({ ok: false, error: "server error" }, 500);
    }
  },
};
