// yamen-stats — Cloudflare Worker counter for YZ Player (free tier).
// Version: 2026-12-07 — hb records store the full heartbeat fields
// (device_name, mac, playing, play_kind, profile_slot, uptime_s,
// days_left, lock_state, update_available, maintenance_active,
// offline_since, trigger) for the panel Devices screen (§2, v1.0.21);
// generate_request / generate relay endpoints for distributor
// auto-approve (§4, v1.0.21): the distributor's panel asks the
// worker, the owner's panel auto-approves and relays the code
// ENCRYPTED (sealed box to the distributor's public key) — the
// plaintext code never sits on the worker or GitHub.
// §13 (v1.0.21): hb records also store current_title, last_error (+
// last_error_at), activation_attempts (+ activation_attempt_result) —
// "everything in the player shows in the panel". last_error and
// activation_attempts accept a flat form (string / number) or an
// object form ({message, at} / {count, last_result}); both are
// normalised to the same flat stored fields.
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
//   POST /ping  {app, v, platform, event: "activate", serial_hash,
//                device_id, mac, result, timestamp}
//     - activation-attempt report from the player. serial_hash only —
//       the raw serial is NEVER stored or sent. One KV write per
//       report: appended to the per-day queue key act:<YYYY-MM-DD>
//       (capped at 500 entries, oldest dropped).
//   GET /stats?key=STATS_KEY
//     - {totals, by_country, by_day} for the admin panel.
//   GET /activations?key=STATS_KEY
//     - {ok, activations:[...]} flat list, newest first (see README).
//   POST /activations/ack  {key: STATS_KEY, ids: [...]}
//     - removes the listed reports from the queue; {ok, acked: N}.
//   POST /parental  {serial_hash, rules}
//     - saves parental rules for one serial (keyed by its SHA-256 hash).
//       One KV write per save. See README for the rules schema.
//   GET /parental?hash=<serial_hash>
//     - {ok, rules} — rules is null when no rules were ever saved.
//       No STATS_KEY needed: the hash IS the capability (only someone
//       who knows the serial can compute it).
//   POST /ping  {app, v, platform, event: "pin_reset_request",
//                serial_hash, device_id, mac, timestamp}
//     - PIN-reset request from the player (app-lock PIN forgotten).
//       Stored in the same per-day act: queue as an activation attempt,
//       with event:"pin_reset_request" preserved so the panel can branch
//       on it (never counts toward failures, never bans). serial_hash
//       may be "" (admin-activated device, no typed serial).
//   POST /ping  {app, v, platform, event: "heartbeat", serial_hash,
//                device_id, mac, state, tier, version, timestamp, ...}
//     - Player pulse: stored as last_seen per (serial_hash, device_id)
//       under hb:<serial_hash>:<device_id>. The panel reads them via
//       GET /heartbeats. A beat is telemetry, never proof.
//     - Since 2026-12-07 the hb record also stores the extra fields
//       the player already sends (device_name, mac, playing, play_kind,
//       profile_slot, uptime_s, days_left, lock_state, update_available,
//       maintenance_active, offline_since, trigger) so the panel's
//       Devices screen can show the full device details. Strings are
//       capped at 64 chars, numbers must be finite, booleans as-is;
//       null/absent fields are simply not stored (old records stay
//       thin until the next real beat).
//     - §13 (2026-12-07): also current_title, last_error (+ last_error_at),
//       activation_attempts (+ activation_attempt_result). One KV write
//       per beat — the new fields ride the same record, no extra writes.
//   GET /heartbeats?key=STATS_KEY
//     - {ok, heartbeats:[...]} all last-seen records, newest first.
//   POST /ping  {app, v, platform, event: "generate_request",
//                distributor, distributor_name, count, profile,
//                months, tier, timestamp}
//     - Distributor generate request (panel v1.0.21 §4): the
//       distributor's panel cannot sign (the seed never leaves the
//       owner's phone), so it asks here instead. Stored in the same
//       per-day act: queue as an activation attempt, with
//       event:"generate_request" preserved so the owner's panel can
//       pull it via GET /activations (same mechanism as §58) and
//       auto-approve it. Returns {ok, queued, id} — the id is the
//       key the distributor's panel polls for the encrypted code.
//   POST /generate  {key: STATS_KEY, request_id, distributor, ciphertext}
//     - Owner's panel relays the generated serial code ENCRYPTED
//       (sealed box to the distributor's public key) for one
//       generate request. Stored as gen:<request_id>, 7-day TTL.
//       STATS_KEY required. The worker never sees the plaintext.
//   GET /generate/<request_id>
//     - Distributor's panel fetches the encrypted code for its
//       request. Public read: the ciphertext is opaque without the
//       distributor's private key, and the id is an unguessable
//       UUID. 404 while the owner has not approved yet.
//   POST /sync  {key: STATS_KEY, name, version, content}
//     - Live channel: the panel pushes a license file's content +
//       a monotonically increasing version after every successful
//       GitHub publish. Stored as lic:<name>. The worker NEVER
//       verifies signatures — the signature lives inside the content
//       and the player verifies it. A version <= the stored version
//       is rejected (400 "stale version") so an old signed file
//       replayed cannot overwrite a newer one.
//   GET /sync
//     - {ok, versions:{<name>: <version>, ...}} version vector, tiny.
//       Public, no-store. The player polls this every 15 s.
//   GET /sync/<name>
//     - {ok, name, version, updated_at, content} or 404. Public,
//       no-store.
//
// Limits (free tier): 100k Worker requests/day, 100k KV reads/day,
// 1k KV writes/day, 1k KV lists/day, 1k KV deletes/day. A KV list()
// is metered separately from reads — that is why GET /sync reads one
// key instead of listing.
// Exact per-call costs:
//   POST /ping install/open, counted: 3 reads + 3 writes; a repeat
//     (dedupe hit) is 1 read, 0 writes. POST /ping activate or
//     pin_reset_request: 1 read + 1 write. POST /ping heartbeat:
//     1 write. GET /sync: 1 read, 0 lists. GET /sync/<name>: 1 read.
//     POST /sync: 2 reads + 2 writes. GET /activations: up to 30
//     reads. GET /heartbeats: 1 list + 1 read per device.
//     GET /stats: ~15 lists + reads — the panel does not call it yet;
//     never add an auto-refresh without reworking it.
//     POST /activations/ack: 1 list + reads/writes for affected days.
// The binding constraint is KV WRITES: a heartbeat every 5 min is
// 288 writes/day/device, so the free tier covers ~3 devices on
// heartbeats alone (install/open counters alone would cover ~300
// devices/day). Past that, lengthen the beat interval (player-side)
// or move the counters to D1 (100k writes/day free) or a paid plan.

function json(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: {
      "content-type": "application/json",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type",
      "cache-control": "no-store",
    },
  });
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

function actDayKey(dateStr) {
  return "act:" + dateStr;
}

var ACT_DAY_CAP = 500;
var HEX64 = /^[0-9a-fA-F]{64}$/;
var ISO_PREFIX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;

function countryOf(request) {
  var cc = (request.cf && request.cf.country) || "XX";
  return String(cc).toUpperCase().slice(0, 2);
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

async function bump(kv, key) {
  var cur = parseInt((await kv.get(key)) || "0", 10) || 0;
  await kv.put(key, String(cur + 1));
}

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
  return null;
}

async function handleActivate(body, request, env) {
  var err = validateActivate(body);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  var report = {
    id: newReportId(),
    serial_hash: body.serial_hash,
    device_id: body.device_id,
    mac: body.mac,
    result: body.result,
    timestamp: body.timestamp,
    received_at: new Date().toISOString(),
    country: countryOf(request),
  };
  await appendActReport(env.STATS_KV, request, report);
  return json({ ok: true, queued: true, id: report.id });
}

async function appendActReport(kv, request, report) {
  var day = todayUTC();
  var key = actDayKey(day);
  var list = [];
  try {
    list = JSON.parse((await kv.get(key)) || "[]");
  } catch (e) {
    list = [];
  }
  if (!Array.isArray(list)) list = [];
  list.push(report);
  if (list.length > ACT_DAY_CAP) {
    list = list.slice(list.length - ACT_DAY_CAP);
  }
  await kv.put(key, JSON.stringify(list));
  return report.id;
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
  return null;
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
  await appendActReport(env.STATS_KV, request, report);
  return json({ ok: true, queued: true, id: report.id });
}

// --- distributor generate requests (§4, v1.0.21) --------------------------
// The distributor's panel cannot sign (the seed never leaves the
// owner's phone/vault), so it asks the worker instead. Requests ride
// the same per-day act: queue as activation attempts, with
// event:"generate_request" preserved — the owner's panel pulls them
// via GET /activations (same mechanism as §58) and auto-approves
// them when the owner enabled auto-approve for that distributor.
// The signed serial is generated by the owner's panel; the CODE is
// relayed back ENCRYPTED (sealed box to the distributor's public
// key) via POST /generate — the worker never sees plaintext codes.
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
    body.count !== undefined &&
    (typeof body.count !== "number" ||
      !isFinite(body.count) ||
      Math.floor(body.count) !== body.count ||
      body.count < 1 ||
      body.count > 100)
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
    body.months !== undefined &&
    (typeof body.months !== "number" ||
      !isFinite(body.months) ||
      body.months <= 0 ||
      body.months > 120)
  ) {
    return "bad months";
  }
  if (
    body.tier !== undefined &&
    (typeof body.tier !== "string" || body.tier.length > 64)
  ) {
    return "bad tier";
  }
  if (
    typeof body.timestamp !== "string" ||
    !ISO_PREFIX.test(body.timestamp) ||
    isNaN(Date.parse(body.timestamp))
  ) {
    return "bad timestamp";
  }
  return null;
}

async function handleGenerateRequest(body, request, env) {
  var err = validateGenerateRequest(body);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  var report = {
    id: newReportId(),
    event: "generate_request",
    serial_hash: "",
    device_id: typeof body.device_id === "string" ? body.device_id : "",
    mac: typeof body.mac === "string" ? body.mac : "",
    distributor: body.distributor,
    distributor_name:
      typeof body.distributor_name === "string" ? body.distributor_name : "",
    count: typeof body.count === "number" ? body.count : 1,
    profile: typeof body.profile === "string" ? body.profile : "",
    months: typeof body.months === "number" ? body.months : 0,
    tier: typeof body.tier === "string" ? body.tier : "",
    result: "requested",
    timestamp: body.timestamp,
    received_at: new Date().toISOString(),
    country: countryOf(request),
  };
  await appendActReport(env.STATS_KV, request, report);
  return json({ ok: true, queued: true, id: report.id });
}

var GEN_TTL_SECONDS = 7 * 86400;

function generateKey(requestId) {
  return "gen:" + requestId;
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
    return json({ ok: false, error: "bad json" }, 400);
  }
  if (!generateAuthorized(request, body, env)) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  if (
    typeof body.request_id !== "string" ||
    !body.request_id ||
    body.request_id.length > 128
  ) {
    return json({ ok: false, error: "bad request_id" }, 400);
  }
  if (
    typeof body.distributor !== "string" ||
    !body.distributor ||
    body.distributor.length > 64
  ) {
    return json({ ok: false, error: "bad distributor" }, 400);
  }
  if (
    typeof body.ciphertext !== "string" ||
    !body.ciphertext ||
    body.ciphertext.length > 4096
  ) {
    return json({ ok: false, error: "bad ciphertext" }, 400);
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
  return json({ ok: true });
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
  return json({
    ok: true,
    request_id: stored.request_id,
    distributor: stored.distributor,
    ciphertext: stored.ciphertext,
  });
}

var HB_OPT_FIELDS = ["state", "tier", "version", "platform", "device_name", "mac", "play_kind", "lock_state", "trigger", "offline_since", "current_title", "last_error_at", "activation_attempt_result"];
var HB_BOOL_FIELDS = ["playing", "update_available", "maintenance_active"];
var HB_NUM_FIELDS = ["profile_slot", "uptime_s", "days_left"];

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
  if (flat === "number" && typeof v === "number" && isFinite(v)) {
    return null;
  }
  if (typeof v === "object" && !Array.isArray(v)) {
    var main = v[objKeys[0]];
    var extra = v[objKeys[1]];
    if (flat === "string") {
      if (typeof main !== "string" || main.length > 64) return "bad " + name;
    } else {
      if (typeof main !== "number" || !isFinite(main)) return "bad " + name;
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
  for (var i = 0; i < HB_OPT_FIELDS.length; i++) {
    var f = HB_OPT_FIELDS[i];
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
  for (var k = 0; k < HB_NUM_FIELDS.length; k++) {
    var nf = HB_NUM_FIELDS[k];
    if (
      body[nf] !== undefined &&
      body[nf] !== null &&
      (typeof body[nf] !== "number" || !isFinite(body[nf]))
    ) {
      return "bad " + nf;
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
  await env.STATS_KV.put(
    heartbeatKey(body.serial_hash, body.device_id),
    JSON.stringify(rec)
  );
  return json({ ok: true });
}

async function handleHeartbeats(request, env) {
  if (!authorized(request, env)) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  var kv = env.STATS_KV;
  var keys = await listAll(kv, "hb:");
  var all = [];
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
  return json({ ok: true, heartbeats: all });
}

// --- /sync live channel -----------------------------------------------------
// The panel pushes a license file's content + a monotonic version after
// every successful GitHub publish; the player polls GET /sync (version
// vector) and pulls changed files via GET /sync/<name>. GitHub stays the
// source of truth; the worker never verifies signatures — the signature
// lives inside the content and the player verifies it.
var SYNC_NAME = /^[a-z0-9][a-z0-9_-]*\.json$/i;
var SYNC_MAX_CONTENT_CHARS = 1000000;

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

async function handleSyncPush(request, env) {
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return json({ ok: false, error: "bad json" }, 400);
  }
  if (!syncAuthorized(request, env, body)) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  if (typeof body.name !== "string" || !SYNC_NAME.test(body.name)) {
    return json({ ok: false, error: "bad name" }, 400);
  }
  if (
    typeof body.version !== "number" ||
    !Number.isInteger(body.version) ||
    body.version < 1
  ) {
    return json({ ok: false, error: "bad version" }, 400);
  }
  if (
    !body.content ||
    typeof body.content !== "object" ||
    Array.isArray(body.content)
  ) {
    return json({ ok: false, error: "bad content" }, 400);
  }
  var contentStr = JSON.stringify(body.content);
  if (contentStr.length > SYNC_MAX_CONTENT_CHARS) {
    return json({ ok: false, error: "content too large" }, 400);
  }
  var kv = env.STATS_KV;
  var key = syncKey(body.name);
  var raw = await kv.get(key);
  if (raw) {
    var stored;
    try {
      stored = JSON.parse(raw);
    } catch (e) {
      stored = null;
    }
    if (
      stored &&
      typeof stored.version === "number" &&
      body.version <= stored.version
    ) {
      return json({ ok: false, error: "stale version" }, 400);
    }
  }
  var name = body.name.toLowerCase();
  await kv.put(
    key,
    JSON.stringify({
      name: name,
      version: body.version,
      updated_at: new Date().toISOString(),
      content: body.content,
    })
  );
  // Keep the single-key version vector in step with the file. A
  // throw here surfaces as a 500 via the outer catch, so a push
  // never reports success while the vector still points at the old
  // version.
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
  await kv.put(SYNC_VECTOR_KEY, JSON.stringify(vector));
  return json({ ok: true, name: name, version: body.version });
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
          if (typeof v === "number" && isFinite(v)) versions[n] = v;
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
  var raw = await env.STATS_KV.get(syncKey(name));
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
  // De-dupe: install once per id, open once per id per day.
  var markKey = event === "install"
    ? "seen:i:" + id
    : "seen:o:" + id + ":" + day;
  if (await kv.get(markKey)) {
    return json({ ok: true, counted: false });
  }
  await kv.put(markKey, "1");
  await bump(kv, dayKey(day, event, cc));
  await bump(kv, totKey(event, cc));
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
  if (!env.STATS_KEY) return false;
  var url = new URL(request.url);
  if (url.searchParams.get("key") === env.STATS_KEY) return true;
  try {
    if (request.headers.get("X-STATS-KEY") === env.STATS_KEY) return true;
  } catch (e) {}
  return false;
}

async function handleStats(request, env) {
  if (!authorized(request, env)) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  var kv = env.STATS_KV;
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
  // Last 14 days, newest first.
  var byDay = [];
  var now = new Date();
  for (var d = 13; d >= 0; d--) {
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
  return json({ ok: true, totals: totals, by_country: countries, by_day: byDay });
}

async function handleActivations(request, env) {
  if (!authorized(request, env)) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  var kv = env.STATS_KV;
  // Most recent 30 days only — older days accumulate in KV but are no
  // longer scanned on every read.
  var all = [];
  var now = new Date();
  for (var d = 0; d < 30; d++) {
    var dt = new Date(now.getTime() - d * 86400000);
    var name = actDayKey(dt.toISOString().slice(0, 10));
    var raw = await kv.get(name);
    if (!raw) continue;
    var list;
    try {
      list = JSON.parse(raw);
    } catch (e) {
      continue;
    }
    if (!Array.isArray(list)) continue;
    for (var j = 0; j < list.length; j++) {
      all.push(list[j]);
    }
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
  return json({ ok: true, activations: all });
}

// --- Parental rules ----------------------------------------------------------
// Keyed by serial_hash (SHA-256 of the serial). The serial itself is the
// authentication: whoever knows the serial can compute its hash, exactly
// like activation. The worker cannot verify the serial itself, it only
// sees the hash — no additional auth is possible on the worker without
// the panel's signing key. A leaked serial lets its holder change the
// rules, same as activation itself.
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
    return json({ ok: false, error: "bad json" }, 400);
  }
  if (!env.STATS_KEY) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  var keyOk = body.key === env.STATS_KEY;
  if (!keyOk) {
    try {
      keyOk = request.headers.get("X-STATS-KEY") === env.STATS_KEY;
    } catch (e) {}
  }
  if (!keyOk) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  if (!Array.isArray(body.ids)) {
    return json({ ok: false, error: "bad ids" }, 400);
  }
  var want = {};
  for (var i = 0; i < body.ids.length; i++) {
    if (typeof body.ids[i] === "string") want[body.ids[i]] = true;
  }
  var kv = env.STATS_KV;
  var keys = await listAll(kv, "act:");
  var acked = 0;
  for (var k = 0; k < keys.length; k++) {
    var name = keys[k].name;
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
      if (list[j] && want[list[j].id]) {
        acked++;
      } else {
        kept.push(list[j]);
      }
    }
    if (kept.length !== list.length) {
      // One write per affected day key only.
      await kv.put(name, JSON.stringify(kept));
    }
  }
  return json({ ok: true, acked: acked });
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
