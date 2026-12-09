// yamen-stats — Cloudflare Worker counter for YZ Player (free tier).
// Version: 2026-12-09 — §19 audit #6 fix batch (worker lows only),
// build "2026-12-09-§19" (see GET /version).
//   §19 (2026-12-09): [Worker A6-L1] + [Worker A5-L1] GET
//     /activations/requests paginates (cursor + limit, opaque
//     (created_at, id) cursor in the /activations N-L10 style;
//     limit default 100, max 500; no params = first page,
//     newest-first; next_cursor null when done) and carries a
//     light per-IP cap of 60 authed calls/minute (429 over it —
//     the key-check button fires this GET on every tap and the
//     endpoint had no throttle at all; 60/min is several times
//     above the fastest tap rate the panel can physically
//     produce, so normal use can never 429). [Worker A5-L4] an
//     unparseable `mac` on POST /activations/request is stored
//     as "" instead of 400ing the whole attempt report (mac is
//     best-effort telemetry). [Worker A5-L2] post-write dedupe
//     sweep + a second dedupe check immediately before storing:
//     after storing, the handler re-reads the dedupe index — if
//     a concurrent identical request won the index, our
//     just-stored record is deleted and the winner's id is
//     returned (the loser consumes no rate-limit budget); this
//     narrows the check-then-act race window from the whole
//     request to a single KV round trip, it does not close it
//     entirely (KV has no compare-and-swap) — a duplicate can
//     still land if the winner's index put falls in the gap
//     between the loser's last check and its re-read, and the
//     panel should resolve duplicates by (device_id,
//     serial_hash) if it ever sees two pending rows for one
//     device. No change to serial
//     evaluation/serving, registry-signature gating, or
//     IP_HASH_KEY handling; no change to the POST 5/hour cap,
//     the dedupe-before-limit ordering, header-only auth on
//     list/resolve, the 35-day TTL, or the validation rules
//     for device_id / serial_hash / result / ref.
//   §18 (2026-12-08): activation-request mailbox — the player /
//     activation page reports an activation attempt and the panel
//     resolves it. POST /activations/request (NO auth — the player
//     has no key) accepts {device_id, serial_hash, mac, result,
//     timestamp, ref?}; the serial_hash arrives READY (SHA-256 of
//     the normalised serial, computed by the player) — the worker
//     NEVER sees, hashes, logs, or stores a plaintext serial, and
//     a body carrying a `serial` field is refused 400. Stored:
//     {id (UUID), device_id, serial_hash, mac, result, timestamp,
//     ref?, status:"pending", created_at} under actreq:r:<id> with
//     a dedupe index actreq:d:<device_id>:<serial_hash> (35-day
//     TTL, ACT_TTL); a repeat of a pending (device_id,
//     serial_hash) returns the existing id with 200 and consumes
//     no rate-limit budget. Rate limit: 5 NEW requests per IP per
//     hour (ACTREQ_IP_HOUR_CAP); no separate per-minute bucket —
//     the hour cap already bounds any burst to 5 new requests
//     (each costs 2 writes + 1 counter write), and a minute cap
//     would only add false positives when a household powers on
//     2-3 TVs at once plus an extra counter write per request.
//     The bucket is the §17 HMAC bucket when IP_HASH_KEY is set,
//     else the raw IP (parental style); with no IP observed the
//     limit is skipped. GET /activations/requests?status=pending
//     and POST /activations/requests/:id/resolve are X-STATS-KEY
//     HEADER ONLY (no ?key=, no body key — the fixed contract);
//     resolve marks approved/rejected (optional Arabic reason,
//     truncated to 500 chars), deletes the dedupe index so the
//     same device may request again, and is idempotent —
//     re-resolving returns the stored resolution unchanged. The
//     worker does NO serial-existence verification and NO signing:
//     it is the mailbox + status tracker; the panel verifies
//     (exists/valid/expired/suspended/banned/revoked/device-count)
//     and signs + publishes the activation record. No change to
//     serial evaluation/serving, registry-signature gating, or
//     IP_HASH_KEY handling.
//   §17 (2026-12-08, fourth audit): A4-H1 global per-IP heartbeat
//     bucket — anomalous beats only (a new device's first beat, or
//     a beat <4 min after the same device's previous beat) are
//     counted per IP per day (cap 200) and per minute (cap 10),
//     checked before the per-device logic. Routine 5-min beats are
//     NEVER counted: a precise per-beat counter would cost +1 KV
//     write per beat and double heartbeat writes (2 devices:
//     576 -> 1,152 writes/day, over the 1,000/day free-tier
//     budget), so the counter only tracks the beats a flood is
//     made of — rotation (endless new device ids) and fast
//     re-beats. A healthy household (2-3 devices at 5-min beats)
//     never touches the counter and can never be capped by it; a
//     slow wide flood (pre-registered ids at a legit cadence) is
//     bounded by the new-device count, not by this bucket — the
//     free tier supports ~3 beating devices total, so fleet growth
//     past that needs a tier move, not a tighter cap. Counters are
//     exposed via GET /stats (aggregates, authed) and the limits
//     via GET /version; A4-H2 heartbeat_ip_bucket flag on
//     GET /version (true only when IP_HASH_KEY is configured) and
//     the "safe degradation" comment corrected — the unset-key
//     state is safe for the BUDGET (the per-device 1/min check
//     still binds via the sameBucket fallback) but NOT for
//     suppression (no per-IP distinction without the key); A4-H3
//     registry signature verification, ENV-GATED: when the
//     dashboard variable REGISTRY_OWNER_PUBLIC_KEY holds the owner
//     Ed25519 public key, a distributor-accounts.json push must
//     carry a valid whole-file signature (panel _sign_file
//     envelope: Ed25519 over the canonical JSON of the content
//     minus "signature", sort_keys, compact separators, raw
//     UTF-8) or it is refused 400 "bad registry signature"; when
//     the variable is unset the push is accepted exactly as today
//     and GET /version reports registry_signature_enforced:false
//     — the live registry MUST be fetched and verified against
//     the pinned owner key BEFORE the variable is ever set;
//     A4-M3 both sync caps raised 1 MB -> 5 MB together
//     (BODY_CAP_SYNC + SYNC_MAX_CONTENT_CHARS; KV values support
//     25 MB); A4-M4 the vector loop does one final read after
//     its 5 attempts and returns 500 when our entry is still
//     unconfirmed, so the panel retries (the idempotent
//     same-version re-push heals it); A4-M1 the
//     distributor-accounts GET returns 401 when a key was
//     presented but is wrong and 404 only when no key was
//     presented at all, and both responses are header-identical
//     (no CORS either way); handleSyncPush checks header/?key=
//     auth BEFORE parsing the body, so a wrong-key caller with
//     malformed JSON gets 401, not 400; A4-M2 POST
//     /activations/ack accepts ?key= like every other authed
//     endpoint (authorized() OR the body key); A4-M5 the flood
//     scan in /activations runs lazily — the overflow pass for a
//     day is skipped once the page after the cursor is already
//     full from per-type + legacy keys, so a busy queue pays no
//     list at all unless ?floods=1 asks for the field; A4-M6
//     /stats cache TTL raised 900 s -> 3,600 s (daily aggregates;
//     worst case 24 uncached computations/day = 744 lists at
//     days=30, inside the 1,000/day list budget); A4-L1 the
//     N-H5 test seeds its legacy entry under 2026-12-06
//     (pre-cutoff), not today — the worker was behaving as
//     designed; A4-L2 the quiet-/activations cost is ~149 reads
//     + 1 list (corrected in the cost block); A4-L3 stale header
//     comments corrected (version string, s-maxage 15, DELETE
//     cost, quota read, F-4 verify re-read); A4-L4 body.v is
//     truncated to 64 like the other fields instead of 400ing
//     the whole beat; A4-L5 GET /generate/<id> etag includes
//     acked + acked_at; A4-L6 a new last_error with no `at`
//     deletes the stored last_error_at; A4-L7 a beat with no
//     keyed hash deletes a stored last_ip_hash; A4-L8 the F-4
//     re-append re-checks the type cap first and spills to
//     overflow instead of overshooting it (a duplicate id under
//     eventual consistency stays a documented residual);
//     A4-L9 delivery re-reads after the put and retries the
//     version bump when the stored version/ciphertext is not
//     ours (500 "delivery conflict" after 3 attempts); A4-L10
//     GET /version is edge-cached s-maxage=60 + ETag; A4-L11 GET
//     on /generate/<id>/ack returns 405, not 404. A4-L12
//     (parental N-L7(a)-(d) with H-17) stays deferred BY DESIGN
//     — no change.
//   §16 (2026-12-07, third audit): F-1 deploy-order gate — the
//     N-M5 registry-staleness rule bricks ALL distributor
//     generation if the live registry is absent/stale, so the
//     panel must boot-push distributor-accounts.json FIRST and
//     the deploy must only happen once GET /version shows
//     distributor_registry.age_days <= 7 (checked live
//     2026-12-07 ~13:0x EET: /version 404 — live worker is still
//     the OLD build; /sync vector serials.json:1 + revoked.json:2;
//     /sync/distributor-accounts.json 404 anonymous — the registry
//     age is UNVERIFIABLE from outside, so this build is NOT
//     deployed until the parent confirms the boot push / deploy
//     order). NOTE 2026-12-08: the §16 worker IS now live
//     (GET /version serves 2026-12-07-§16, registry fresh
//     2026-12-08, 0 accounts) — the deploy-order gate above is
//     satisfied, not pending; F-2 per-device heartbeat floor 1 beat/10 s regardless
//     of IP, PLUS the per-(device,IP) 1/min bucket; F-3 explicit
//     nulls clear merged heartbeat fields (last_error,
//     last_error_at, offline_since, free_grace_days_left,
//     daily_limit_remaining_min, profile_slot); F-4 verify-after-
//     write in appendActReport (re-read, confirm our id, re-append
//     once if absent; {stored:false} -> 500 so the caller retries);
//     F-5 SYNC_S_MAXAGE raised 10 -> 15 (trade-off: a changed
//     file can take up to ~30 s extra to surface — 15 s edge TTL
//     on the vector + 15 s on the file fetch — against a 15 s
//     poll; the etag-before-read alternative cannot save a KV
//     read, because the etag is a function of the vector content
//     and validating it requires reading the vector — the edge
//     cache is the mechanism that avoids the worker entirely);
//     F-6 N-M2 verify-and-retry documented as a NARROWED
//     residual (point-in-time, not atomic — concurrent pushes to
//     different files can still interleave; deriving the vector
//     from per-file version keys on read would cost a list() per
//     15-s poll and burn the 1k/day list budget, so it is NOT
//     done); F-7 ack double-count fixed (acked ids tracked in a
//     string set, not object identity); F-8 corrupt-repair
//     fallback checks the spill result ({stored:false} when the
//     spill fails, never stored:true for a lost report); F-9 lp()
//     length is now the UTF-8 BYTE count (not UTF-16 units) on
//     both sides — the panel must implement the identical rule;
//     the shared test vector gains a non-BMP char (emoji) and a
//     UUID request_id; F-10 worker + panel signer ship together
//     (verify GET /version capabilities include
//     length-prefixed-canonical before the panel ships); the
//     stale pipe-join test vector in test_worker_audit14.js is
//     annotated as crypto-only, not the canonical; F-11
//     request_id must be UUID format (enforced worker-side);
//     F-12 delivery scans 35 days (GEN_DEDUP_DAYS), like dedup;
//     F-13 last_ip_hash is now an HMAC-SHA256 keyed by the
//     dashboard secret IP_HASH_KEY (never in the repo, never
//     shared with the panel); when IP_HASH_KEY is unset the
//     per-IP bucket is skipped and the F-2 per-device floor
//     alone applies (NOT "safe degradation" — see the §17
//     correction: safe for the budget, not for suppression) and
//     NO IP-derived field is stored; F-14 /activations scans until
//     the cursor is found (bounded by the days window) instead
//     of stopping at the early-exit page; F-15 announcements.json
//     accepts a top-level ARRAY (player accepts it); F-16
//     handleGenerateAck authenticates FIRST, then checks
//     delivery existence (no existence oracle); F-17 parental
//     rate-limit check-then-act + increment-after-write ACCEPTED
//     as-is (no code change).
//   §15 (2026-12-07, second audit): N-C1 guard (Ed25519 edAdd a=-1
//     fix, RFC 8032 vectors — verified, not regressed); N-H1
//     heartbeat caps raised to the player contract (current_title /
//     last_error 200, profile_name 100, last_result 200) and
//     over-long fields TRUNCATED instead of rejecting the beat;
//     N-H2 beats merge into the stored record (present fields
//     overwrite, absent kept); N-H3 heartbeat rate limit gains a
//     per-IP component (cf-connecting-ip hash); N-H4 stale-beat
//     compare uses Date.parse() instants and last_seen is stored in
//     UTC Z form; N-H5 /activations reads per-type keys first,
//     legacy keys only for pre-§14 dates (<= 2026-12-07, 35-day
//     TTL), overflow keys only when a flood is indicated; N-H6 GET
//     /sync + GET /sync/<name> carry s-maxage=10 + ETag (304 on
//     If-None-Match); N-M1 STATS_KEY-gated DELETE /sync/<name>;
//     N-M2 vector updates verify-and-retry; N-M3 dist-accts push
//     writes the registry BEFORE the file and same-version
//     identical-content re-pushes are idempotent; N-M4 deliver-
//     then-ack is a hard panel rule, and delivery also consults a
//     gen-processed:<id> record left by /activations/ack; N-M5 the
//     distributor registry is refused as stale when its updated_at
//     is older than 7 days (age also exposed via GET /version);
//     N-M6 quota is derived from the stored queue (no separate
//     counter, so no double-billing); N-M7 "activated" added to
//     HB_STATE_ENUM; N-M8 bump() is approximate (documented) and
//     the install/open cost comment is corrected (6 reads + 4
//     writes); N-M9 /stats computes only the requested days,
//     cache TTL 900 s, cache keyed per days; N-M10 sig is NOT
//     stored in the queued generate report; N-M11 pinned shapes
//     for the remaining allowlisted files (from license.js
//     readers); whole-file signature verification is NOT done
//     worker-side — no owner-pubkey binding is configured and the
//     player already verifies-if-present; N-M12 sync versions
//     bounded to <= 2^31; N-L1 GET /version; N-L2 body-size caps
//     on all POSTs (413); N-L3 decode failures are 400 and 500s
//     never carry CORS; N-L4 wrong method on a known path is 405,
//     OPTIONS allow-headers includes X-STATS-KEY; N-L5
//     distributor-auth failures collapse to one generic 401;
//     N-L6 last_error_at + offline_since must be valid ISO,
//     trigger ∈ {periodic, state, launch}, time_source ∈ {server,
//     floor, clock}, body.v over 64 is 400 like body.version, v
//     wins over version when both are sent, app is stored from
//     the heartbeat; N-L7(e) POST /parental is rate-limited (10
//     saves/hash/day, 20/IP/day); (a)-(d) stay deferred with H-17;
//     N-L8 GET /generate/<id> is edge-cached (s-maxage=60) instead
//     of a write-backed counter (a counter would convert a read
//     flood into a write flood against the 1k/day budget),
//     delivery records carry version/delivered_at so a same-
//     distributor re-delivery is visible, and the effective
//     receipt window is 7 d delivery TTL vs 30 d ack key; N-L9
//     corrupt act lists are quarantined + repaired (never
//     overflow-only), corrupt overflow keys are quarantined +
//     rebuilt (never 500), ack re-reads before writing, ack
//     rejects non-string ids with 400; N-L10 /activations cursor
//     is (received_at, id), not an offset; N-L11 canonical form
//     is LENGTH-PREFIXED (see CR-2 contract below) — this replaces
//     the §14 pipe join on BOTH sides; N-L12 allowlist re-verified
//     against license.js LICENSE_FILES; N-L13 floods are included
//     only when ?floods=1; N-L14 findActReport scans per-type
//     keys first, the generate dedup window is 35 days (= queue
//     retention), the quota counter is removed, bump()'s
//     check-then-act overshoot is documented as residual.
//   CR-1 worker: /sync shape-validates content per file name (allowlist
//     = the player's LICENSE_FILES + distributor-accounts.json, which is
//     push-only for the registry and NEVER served publicly — see below).
//   CR-2 + CR-4 worker: generate_request is authenticated (Ed25519,
//     distributor keypair, verified against the stored
//     distributor-accounts registry), requires a non-empty request_id
//     supplied by the distributor's panel (the worker uses it as the
//     report id), and enforces a per-distributor daily quota of 100
//     serials/day (UTC day). Unsigned/legacy requests are refused.
//     All distributor-auth failures return one generic 401
//     "unauthorized" (N-L5) — no username-enumeration or suspension
//     oracle. The registry is refused as stale when its updated_at
//     is older than REGISTRY_MAX_AGE_DAYS (7) (N-M5).
//   H-1: rate limiting — 1 heartbeat/min per device (server time),
//     20 installs/opens per IP/day, per-device/per-serial caps on the
//     act queue; 429 when limited. Install/open counters are the
//     sheddable class; activate/pin/generate/heartbeat/swap are never
//     shed for budget reasons.
//   H-15: separate act-queue keys + caps per event type; overflow
//     spills to act-overflow:<date>:<event> instead of dropping the
//     oldest; floods are visible via the `floods` field of /stats and
//     /activations ONLY when ?floods=1 (N-L13) — derived from
//     overflow keys, zero extra writes.
//   H-16: stale beats (last_seen older than stored, compared as
//     Date.parse() instants, N-H4) are ignored; tier ∈ {free, pro,
//     trial}, state ∈ the 12 states evaluate() emits (N-M7 added
//     "activated"); negative numbers rejected (days_left allows -1
//     only: the player's unlimited-admin sentinel, license.js:1876).
//   H-17: NO CHANGE to /parental (stays for back-compat until the
//     player switches to the panel-signed parental file).
//   M-20: client timestamps rejected when >5 min in the future or
//     >24 h old, except replays flagged queued:true / wiped:true
//     (age capped at 7 days).
//   M-21: "swap" handler (validate like activate, event "swap").
//   M-22: /heartbeats, /activations, /stats paginated (limit +
//     cursor); /activations/ack scoped to named days; /stats cached
//     1 hour (A4-M6, §17 — was 15 min), keyed per days value.
//     /activations cursor is
//     (received_at, id) (N-L10), not an offset.
//   M-23: retry loops with re-read on the read-modify-write paths;
//     corrupt stored sync data is REJECTED, not "any version OK".
//     The vector write verifies-and-retries (N-M2); the ack loop
//     re-reads before writing (N-L9c).
//   M-24: /generate delivery verifies the request exists and the
//     distributor matches; overwrites rejected unless same
//     distributor (re-delivery bumps version + delivered_at, N-L8);
//     receipt endpoint POST /generate/<id>/ack (Ed25519 over the
//     length-prefixed request_id + distributor, same registry).
//     HARD ORDERING RULE (N-M4): the panel must deliver-then-ack —
//     acking first removes the queue entry the delivery check
//     needs; delivery also consults the gen-processed record an
//     ack leaves behind.
//   M-25: TTLs — seen:o: 2 days, seen:i: 90 days, act: 35 days,
//     hb: 30 days. Parental keys stay persistent by design.
//     Generate dedup window is 35 days (= queue retention, N-L14).
//   L-17: ?key= still accepted during the migration window;
//     authenticated responses do NOT send access-control-allow-origin
//     * (public responses keep it). 500s never carry CORS (N-L3).
//   L-18: /activations/ack caps ids at 500, optional event filter,
//     non-string ids are 400 (N-L9d).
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
//   POST /activations/request  {device_id, serial_hash, mac, result,
//                timestamp, ref?}  (§18, NO auth)
//     - activation-request mailbox: the player / activation page
//       asks the panel to verify + activate. serial_hash arrives
//       READY (SHA-256 of the normalised serial, lowercase hex) —
//       the worker never sees a plaintext serial; a body with a
//       `serial` field is refused 400. device_id must be
//       TV-[A-Z0-9]{6} (the only player shape; license.js
//       isTvDeviceCode emits the unambiguous-alphabet subset of
//       it — no I, O, 0, 1 — and the old YP-TV-XXXXXXXXXX shape is
//       migrated away on-device, so nothing else is accepted).
//       mac is "" (the TV web app cannot read its own MAC) or a
//       colon MAC; an unparseable mac is stored as "" (§19 A5-L4)
//       instead of rejecting the report — mac is best-effort
//       telemetry, never a reason to drop an attempt. result ∈
//       {valid, invalid, unknown} is the
//       PLAYER's local check outcome and is never trusted blindly
//       (the panel re-verifies); timestamp must be a fresh ISO
//       time (M-20 rule: ≤5 min in the future, ≤24 h old, ≤7 days
//       when queued:true); ref, when present, is YAM-\d{6}.
//       Stored as actreq:r:<uuid> {id, device_id, serial_hash,
//       mac, result, timestamp, ref?, status:"pending",
//       created_at}, 35-day TTL, plus dedupe index
//       actreq:d:<device_id>:<serial_hash>. A pending duplicate
//       returns the existing id (200, no new write, no budget
//       consumed). Rate limit: 5 NEW requests/IP/hour (429 over).
//       A concurrent identical request that also stores is
//       caught by the §19 post-write sweep (the loser deletes
//       its record and returns the winner's id). Returns
//       {ok, id, status:"pending"}.
//   GET /activations/requests?status=pending  (§18, X-STATS-KEY
//                header ONLY; §19: paginated + per-IP capped)
//     - {ok, requests:[{id, device_id, serial_hash, mac, result,
//       timestamp, ref?, status, created_at[, resolved_at,
//       reason]}], next_cursor} — pending first (default
//       status=pending; status=all lists every status), newest
//       first. limit default 100, max 500; cursor is an opaque
//       (created_at, id) cursor (same convention as GET
//       /activations, N-L10); next_cursor is null when done, and
//       a call with no cursor/limit returns the first page.
//       A bad cursor is 400 `bad cursor`. The authed GET is
//       capped at 60 calls/IP/minute (429 `rate limited` over
//       it). Never a plaintext serial.
//   POST /activations/requests/:id/resolve  {status, reason?}
//                (§18, X-STATS-KEY header ONLY)
//     - marks the request approved|rejected (reason optional,
//       Arabic, truncated to 500 chars); leaves the pending queue
//       and frees the dedupe index. 404 on unknown id; 400 on a
//       bad status. Re-resolving returns the stored resolution
//       unchanged (idempotent). Returns {ok, id, status}.
//   GET /stats?key=STATS_KEY[&limit=&cursor=&days=&floods=1]
//     - {totals, by_country, by_day[, floods]} for the admin panel.
//       Computed aggregates are cached 1 hour in KV (A4-M6, §17)
//       (stats:cache:<days>). by_country paginates (limit default
//       50, max 200, cursor = offset); by_day covers `days` days
//       (default 14, max 30) and only those days are computed
//       (N-M9). floods is included only when ?floods=1 (N-L13).
//   GET /activations?key=STATS_KEY[&limit=&cursor=&days=&event=&floods=1]
//     - {ok, activations:[...], next_cursor[, floods]} flat list,
//       newest first. limit default 100, max 500; cursor is an
//       opaque (received_at, id) cursor (N-L10); days default 30,
//       max 30; event filters to one queue type. Overflow entries
//       carry overflow:true. floods only when ?floods=1 (N-L13).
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
//       proof. Max 1 beat/min per device AND per (device, IP) (429
//       over that; N-H3); a beat whose last_seen is older than the
//       stored one is ignored ({ok:true, stale:true}, no write).
//       Beats MERGE into the stored record (N-H2): present fields
//       overwrite, absent fields are kept. Over-long string fields
//       are TRUNCATED to the player contract caps (N-H1), never a
//       reason to drop the beat. When both v and version are sent,
//       v wins (N-L6). app is stored (N-L6).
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
//       acked / acked_at when the distributor confirmed receipt,
//       and version + delivered_at so a same-distributor
//       re-delivery is visible (N-L8). Edge-cached (s-maxage=60,
//       ETag) — the read flood protection (N-L8); a write-backed
//       per-read counter would convert a read flood into a write
//       flood against the 1k/day budget. Effective receipt window:
//       the delivery lives 7 days (GEN_TTL) while the ack key
//       lives 30 days (GEN_ACK_TTL) — the distributor must ack
//       within 7 days of delivery.
//   POST /generate/<request_id>/ack  {distributor, username, sig}
//     - Delivery receipt: the distributor confirms successful
//       decrypt. Authenticated like CR-2 — Ed25519 signature over
//       the length-prefixed request_id + distributor with the
//       distributor's keypair, verified against the stored accounts
//       file. Stored as gen-ack:<request_id>, 30-day TTL.
//   GET /version
//     - Public: {ok, version, build, capabilities,
//       distributor_registry: {present, updated_at, age_days}}.
//       The version string is "2026-12-09-§19" (N-L1).
//   DELETE /sync/<name>  {key: STATS_KEY}
//     - STATS_KEY-gated: clears a corrupt key (N-M1) — deletes
//       lic:<name> + its vector entry (and the dist-accts registry
//       when the name is distributor-accounts.json). 404 when
//       absent.
//   POST /sync  {key: STATS_KEY, name, version, content}
//     - Live channel: the panel pushes a license file's content +
//       a monotonically increasing version (integer 1..2^31, N-M12)
//       after every successful GitHub publish. Stored as
//       lic:<name>. The worker NEVER verifies signatures — the
//       signature lives inside the content and the player verifies
//       it — EXCEPT distributor-accounts.json, whose whole-file
//       signature IS verified when the dashboard variable
//       REGISTRY_OWNER_PUBLIC_KEY is configured (A4-H3, §17);
//       whole-file verification of the other files is NOT
//       configured: no owner-pubkey binding exists in wrangler.toml
//       and the signature envelope differs per file; the player
//       already verifies-if-present — N-M11). A version <= the stored
//       version is rejected (400 "stale version") so an old signed
//       file replayed cannot overwrite a newer one — EXCEPT a
//       same-version re-push with IDENTICAL content, which is
//       idempotent (200) so a panel retry after a partial failure
//       can re-land the registry write (N-M3). Corrupt stored data
//       is rejected (400 "corrupt stored data"), never treated as
//       "any version OK". Only allowlisted names are accepted.
//       distributor-accounts.json is push-only for the registry
//       (see L-20 note above) and is NOT added to the version
//       vector; its registry write happens BEFORE the file write
//       (N-M3) so a failed push never leaves a file without a
//       registry.
//   GET /sync
//     - {ok, versions:{<name>: <version>, ...}} version vector, tiny.
//       Public. Edge-cached s-maxage=15 + ETag; If-None-Match that
//       matches returns 304 (N-H6). The player polls this every 15 s.
//   GET /sync/<name>
//     - {ok, name, version, updated_at, content} or 404. Public,
//       edge-cached s-maxage=15 + ETag (304 on match, N-H6) —
//       except distributor-accounts.json, which needs STATS_KEY
//       (see L-20 note above).
//
// CR-2 AUTH CONTRACT (generate_request + generate ack):
//   The distributor keypair is Ed25519, created at account creation
//   (panel, roles.add_user path); the private key is in the
//   distributor's vault; the public key (HEX, 32 bytes) is published
//   in distributor-accounts.json under `signing_public_key` (alias
//   `ed25519_public_key` also accepted). NOTE: the file's existing
//   `public_key` field is the X25519 sealed-box key for the §4 code
//   relay — it is NOT the signing key and is never used here.
//   The distributor's panel signs the canonical request string
//   (N-L11 — LENGTH-PREFIXED, replacing the §14 pipe join on both
//   sides; no shipped client exists yet, both sides land in this
//   build; F-9: the length is the UTF-8 BYTE count, identical on
//   both sides — JS: new TextEncoder().encode(f).length, Python:
//   len(f.encode("utf-8"))):
//     canonical = lp(distributor) + lp(distributor_name) +
//       lp(count) + lp(profile) + lp(months) + lp(tier) +
//       lp(timestamp) + lp(request_id)
//     where lp(f) = str(utf8_byte_len(f)) + ":" + f, "" for absent
//     optionals, all fields as strings. Signature is Ed25519,
//     hex-encoded, sent as field `sig`; the request also carries
//     `username` (the distributor's panel username). The worker
//     verifies: (1) request_id non-empty AND UUID format (F-11);
//     (2) username exists in the stored distributor-accounts
//     registry (pushed via /sync — see above);
//     (3) username exists, not suspended, linked distributor ==
//     request distributor field; (4) Ed25519 verify of sig over the
//     canonical string with the registry public key (WebCrypto
//     first, pure-JS RFC 8032 fallback — never "trust the
//     request's key"); (5) per-distributor daily quota 100
//     serials/day (sum of count across queued generate_request
//     entries for the distributor on the UTC day, derived from the
//     stored queue — no separate counter, N-M6); (6) shape
//     validation (tier ∈ {free, pro}, months integer 1–120,
//     count integer 1–100, device_id ≤128, mac ≤64).
//   The generate-ack canonical string is lp(request_id) +
//   lp(distributor), signed the same way, same registry checks.
//   SHARED TEST VECTOR (N-L11(a) + F-9, throwaway test keypair —
//   NOT a real distributor key; the panel builder verifies its
//   signer against this vector before shipping):
//     distributor: "ahmed", distributor_name: "أحمد محمد 😀",
//     count: 5, profile: "default", months: 12, tier: "pro",
//     timestamp: "2026-12-07T09:00:00Z",
//     request_id: "123e4567-e89b-12d3-a456-426614174000" (UUID, F-11)
//     canonical: "5:ahmed22:أحمد محمد 😀1:57:default2:123:pro20:2026-12-07T09:00:00Z36:123e4567-e89b-12d3-a456-426614174000"
//     (distributor_name is 22 UTF-8 bytes: أحمد محمد = 17 bytes +
//     " " + 😀 = 4 bytes; 12 UTF-16 units / 11 code points — the
//     byte count is what pins the rule. The §15 vector without
//     emoji is "5:ahmed17:أحمد محمد1:57:default2:123:pro20:2026-12-07T09:00:00Z5:req-1".)
//     The signature for this vector is produced in the test suite
//     (tests/test_worker_audit16.js, "F-9 shared test vector")
//     with the throwaway keypair it prints; the panel builder
//     must produce the same canonical string for these inputs.
//
// Limits (free tier): 100k Worker requests/day, 100k KV reads/day,
// 1k KV writes/day, 1k KV lists/day, 1k KV deletes/day. A KV list()
// is metered separately from reads — that is why GET /sync reads one
// key instead of listing.
// Exact per-call costs:
//   POST /ping install/open, counted: 6 reads + 4 writes (dedupe
//     read, IP-budget read, mark put, 2 counter bumps each 1 read
//     + 1 write + 1 read-back, IP counter put); a repeat (dedupe
//     hit) is 1 read, 0 writes. POST /ping activate or
//     pin_reset_request or swap: 1 read + 1 write (+1 read for the
//     F-4 verify-after-write re-read, +1 read +1 write on the
//     rare re-append). POST /ping
//     generate_request: reads for registry + dedup (up to 35 days,
//     per-type keys) + 1 quota read (queuedGenerateCount does its
//     own kv.get — NOT folded into the dedup scan), 1 write for
//     the queue append (+1 read for the F-4 verify re-read).
//     POST /ping heartbeat: 2 reads + 2 writes at most — the
//     stored-record read + the IP-bucket counter read, the hb put
//     + the counter put — but the counter put happens ONLY for
//     anomalous beats (a new device's first beat, or a beat <4 min
//     after the same device's previous beat, A4-H1 §17); a routine
//     5-min beat costs 2 reads + 1 write. GET /sync: 1 read, 0
//     lists. GET /sync/<name>: 1 read. POST /sync: 2 reads + 2
//     writes (vector write retried on failure, verified after
//     write; a final read after the loop returns 500 when the
//     vector entry is still unconfirmed, A4-M4). DELETE
//     /sync/<name>: up to 4 reads + 3 writes + 1 delete.
//     GET /activations: reads only until the page after the cursor
//     is fully in hand (F-14: per-day interleaved reads, newest
//     first; per-type keys first, legacy only for pre-§14 dates,
//     overflow only when a flood is indicated AND the page is not
//     already full — A4-M5 — so a busy queue pays 0 lists without
//     ?floods=1); a quiet queue costs ~149 reads + 1 list (A4-L2:
//     4 per-type keys x 30 days = 120 reads + ~29 legacy reads
//     until the window slides past 2026-12-07 around 2027-01-07).
//     GET /heartbeats: 1 list + 1 read per device
//     on the page. GET /stats: 1 read when the 1-hour cache is
//     warm, else 1 + `days` lists + reads (A4-M6: at most 24
//     uncached computations/day, 744 lists at days=30). POST
//     /activations/ack: reads/writes for the named days only
//     (default: last 7 days). GET /generate/<id>: 1 read (+1 for
//     the ack key); edge-cached s-maxage=60 so repeat polls
//     usually cost nothing. POST /generate: up to ~36 reads + 1
//     list + 1 write, +1 read for the delivery verify-after-put
//     (A4-L9). POST /parental: up to 2 reads + 2 writes
//     (rate-limit counters) + 1 write for the rules.
//     GET /version: 1 read (registry age); edge-cached s-maxage=60
//     (A4-L10), so a poll loop usually costs nothing.
//     POST /activations/request: 2 reads + up to 3 writes for a NEW
//     request (rate-limit counter read, dedupe read, record put,
//     dedupe-index put, counter put), plus up to 2 reads for the
//     §19 post-write dedupe sweep (index re-read, winner-record
//     read on a race) and 1 delete when the sweep finds a winner;
//     a pending duplicate is 2 reads + 0 writes (dedupe hit — no
//     budget consumed).
//     GET /activations/requests: 1 list per 1,000 stored keys +
//     1 read per stored request (the mailbox keys end in random
//     UUIDs, so KV list order carries no time order — a correct
//     newest-first page needs the whole mailbox scanned; the
//     mailbox is bounded by the 5/hour/IP POST cap and the list
//     itself is capped at 60/min/IP, §19 A6-L1/A5-L1) + 1
//     counter write for the per-IP cap. POST
//     /activations/requests/:id/resolve: 1 read
//     + 1 write + 1 delete (record put + dedupe-index delete).
// The binding constraint is KV WRITES: a heartbeat every 5 min is
// 288 writes/day/device, so the free tier covers ~3 devices on
// heartbeats alone (install/open counters alone would cover ~300
// devices/day). Past that, lengthen the beat interval (player-side)
// or move the counters to D1 (100k writes/day free) or a paid plan.
// A4-H1 adds at most 1 extra write per ANOMALOUS beat (new device
// or <4-min re-beat), never per routine beat — a healthy fleet's
// write budget is unchanged by the IP bucket.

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

// --- Build version (N-L1) ---------------------------------------------------
var WORKER_VERSION = "2026-12-09-§19";
var WORKER_BUILD_DATE = "2026-12-09";
var WORKER_CAPABILITIES = [
  "signed-generate",
  "length-prefixed-canonical",
  "per-type-queues",
  "pagination",
  "swap-handler",
  "generate-receipt-ack",
  "versioned-delivery",
  "sync-allowlist",
  "sync-delete",
  "registry-staleness",
  "merged-heartbeats",
  "parental-rate-limit",
  "heartbeat-ip-cap",
  "registry-signature-gated",
  "activation-requests",
];

// --- TTLs (M-25; seconds) --------------------------------------------------
var SEEN_OPEN_TTL = 2 * 86400; // seen:o: 2 days
var SEEN_INSTALL_TTL = 90 * 86400; // seen:i: 90 days
var ACT_TTL = 35 * 86400; // act: (+ overflow, ack rewrites) 35 days
var HB_TTL = 30 * 86400; // hb: 30 days (panel treats missing beat as offline)
var GEN_TTL_SECONDS = 7 * 86400; // gen: 7 days (unchanged)
var GEN_ACK_TTL = 30 * 86400; // gen-ack: 30 days
var STATS_CACHE_TTL = 3600; // stats:cache 1 hour (A4-M6, §17: daily
// aggregates — 15 min let up to 96 uncached computations/day through,
// 2,976 lists/day at days=30 against the 1,000/day budget; 1 hour
// caps it at 24/day = 744 lists at days=30)
var RL_IP_TTL = 2 * 86400; // rl:ip: 2 days (covers the day boundary)
var HB_MIN_INTERVAL_MS = 60000; // H-1: max 1 heartbeat/min per device
var IP_INSTALL_OPEN_PER_DAY = 20; // H-1: max 20 installs/opens per IP/day
var DAILY_QUOTA_SERIALS = 100; // CR-2: max 100 serials/day per distributor
var ACK_MAX_IDS = 500; // L-18
var REGISTRY_MAX_AGE_DAYS = 7; // N-M5: distributor registry staleness bound
var GEN_DEDUP_DAYS = 35; // N-L14: dedup window = queue retention (35 days)
var LEGACY_CUTOFF_DATE = "2026-12-07"; // N-H5: legacy act keys only hold
// pre-§14 entries (the §14 deploy date); they age out via the 35-day TTL.
// N-L2: request-body size caps (characters after JSON parse; the
// Content-Length pre-check uses the same limits).
var BODY_CAP_PING = 65536; // 64 KB
var BODY_CAP_SYNC = 5000000; // 5 MB (A4-M3, §17: serials.json grows
// with every serial minted; 1 MB bound at ~1,000-2,000 serials.
// Raised together with SYNC_MAX_CONTENT_CHARS — the lower of the
// two always binds, so raising only one would change nothing.
// KV values support 25 MB; 5 MB covers years of growth.)
var BODY_CAP_GENERATE = 16384; // 16 KB
var BODY_CAP_GENERATE = 16384; // 16 KB
var BODY_CAP_PARENTAL = 65536; // 64 KB
var BODY_CAP_ACK = 65536; // 64 KB (500 ids x ~40 chars + overhead)
var BODY_CAP_ACTREQ = 8192; // 8 KB (§18: activation-request bodies
// are ~200 bytes; the cap is a flood guard, not a real limit)
var ACTREQ_IP_HOUR_CAP = 5; // §18: max NEW activation requests
// per IP per UTC hour (see the §18 header note for why there is
// no separate per-minute bucket).
var ACTREQ_LIST_IP_MIN_CAP = 60; // §19 (A6-L1): max AUTHED GET
// /activations/requests calls per IP per UTC minute. The panel's
// key-check button fires this GET on every tap and the endpoint
// had no throttle at all. 60/min is several times above the
// fastest tap rate the panel can physically produce (one tap =
// one call, in-flight deduped, each call a network round trip of
// hundreds of ms — even hammering the button cannot exceed
// ~10-20 calls/min), so normal panel use can never 429; a
// scripted loop is bounded to 60 lists/min/IP. The cap counts
// authed calls only (401s and 400s consume nothing) and is
// skipped when no IP is observed, like the POST cap.
var ACTREQ_LIST_IP_TTL = 120; // §19: minute-bucket counter TTL
// (seconds) — covers the UTC minute boundary.
var ACTREQ_REASON_MAX = 500; // §18: resolve reason truncation
var GEN_READ_S_MAXAGE = 60; // N-L8: edge cache for GET /generate/<id>
var SYNC_S_MAXAGE = 15; // F-5: edge cache for GET /sync(+/<name>), raised
// from 10 (a 10 s TTL never helps a 15 s poller). Trade-off: a
// changed file can take up to ~30 s extra to surface (15 s edge
// TTL on the vector + 15 s on the file fetch) on top of the 15 s
// poll — accepted for enforcement pushes, which also have the
// 30-min GitHub fallback and the 60-s kill/maintenance polls.
var HB_MIN_INTERVAL_FLOOR_MS = 10000; // F-2: per-device floor — 1 beat
// per 10 s per device regardless of IP, on top of the per-(device,IP)
// 1/min bucket. Without it, alternating two egress IPs defeats the
// 1/min cap entirely (~1 beat/s burns the 1k/day write budget in
// ~17 min).
var HB_IP_DAY_CAP = 200; // A4-H1 (§17): max ANOMALOUS beats per IP
// per day — a new device's first beat, or a beat <4 min after the
// same device's previous beat (HB_FAST_BEAT_MS). Routine 5-min
// beats are never counted (see the §17 header note): counting
// every beat would cost +1 KV write per beat and double heartbeat
// writes, pushing even the known 2-3 device fleet over the
// 1,000/day free-tier write budget. 200 counted events cost at
// most 400 writes (hb + counter) worst case, leaving room for the
// fleet's own beats; a rotation flood is capped after 200 new ids
// per IP per day, a fast flood after 10/min (below).
var HB_IP_MIN_CAP = 10; // A4-H1 (§17): max anomalous beats per IP
// per UTC minute — the burst blunt. A healthy household peaks at
// ~3 simultaneous first beats (all devices powered on at once).
var HB_FAST_BEAT_MS = 240000; // A4-H1 (§17): a beat <4 min after
// the same device's previous beat is "fast" (the player beats
// every 5 min; anything closer is a flood, a replay, or a
// crash-loop) and counts toward the per-IP bucket. A routine
// 5-min beat does not.
var PARENTAL_PER_HASH_DAY = 10; // N-L7(e): saves per serial_hash per day
var PARENTAL_PER_IP_DAY = 20; // N-L7(e): saves per IP per day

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
var UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/; // F-11
var ISO_PREFIX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
var DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;

// Heartbeat enums (H-16). State: the 12 states evaluate() emits in
// license.js (killed, suspended, revoked, not_found, expired, ok,
// free_disabled, not_activated, free, offline_expired, bad_signature
// — plus "activated", added in §15 (N-M7); the player does not emit
// it yet). Tier: free/pro/trial. Trigger (N-L6, pinned from
// license.js sendHeartbeat call sites): periodic / state / launch.
// Time source (N-L6, pinned from heartbeatTimeSource()): server /
// floor / clock. Reason is NOT enum-pinned: evaluate() emits more
// reason strings than the heartbeat ever carries in one place, so
// pinning would risk rejecting legitimate beats — it stays a
// free string (≤64, N-H1 cap) and the observed values are
// documented in the build report.
var HB_STATE_ENUM = [
  "killed", "suspended", "revoked", "not_found", "expired", "ok",
  "free_disabled", "not_activated", "free", "offline_expired",
  "bad_signature", "activated",
];
var HB_TIER_ENUM = ["free", "pro", "trial"];
var HB_TRIGGER_ENUM = ["periodic", "state", "launch"];
var HB_TIME_SOURCE_ENUM = ["server", "floor", "clock"];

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

// F-13: a keyed hash of the client IP for the heartbeat rate-limit
// bucket. HMAC-SHA256 keyed by the dashboard secret IP_HASH_KEY
// (set in the Cloudflare dashboard like STATS_KEY — NEVER in the
// repo, NEVER shared with the panel). A plain hash of an IPv4
// address is reversible by brute force over the 2^32 space, so
// the old FNV-1a bucket hash must never be stored in a
// panel-visible record again. When IP_HASH_KEY is unset, the
// per-IP bucket is SKIPPED and the F-2 per-device floor plus the
// per-device 1/min check (via the sameBucket fallback) alone
// apply — this is safe for the BUDGET but NOT for suppression
// (A4-H2, §17 correction of the old "safe degradation" comment:
// without the key there is no per-IP distinction, so a forger
// who knows a victim's serial_hash + device_id can still suppress
// the real device's beats one minute at a time) — and NO
// IP-derived field is stored in the hb record.
async function ipBucketHash(env, ip) {
  if (typeof ip !== "string" || !ip) return "";
  var secret = env && typeof env.IP_HASH_KEY === "string" ? env.IP_HASH_KEY : "";
  if (!secret) return "";
  try {
    if (typeof crypto === "undefined" || !crypto.subtle) return "";
    var key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    var mac = await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(ip)
    );
    return bytesToHex(new Uint8Array(mac).slice(0, 8));
  } catch (e) {
    return "";
  }
}

// A4-H1 (§17): the global per-IP heartbeat bucket. One counter
// key per IP (or keyed bucket hash) per UTC day:
//   rl:hb-ip:h:<bucketHash>:<YYYY-MM-DD>  (IP_HASH_KEY set)
//   rl:hb-ip:ip:<raw ip>:<YYYY-MM-DD>     (key unset — same raw-IP
//   keying the install/open rl:ip: keys already use; the key name
//   is never served anywhere)
// Value: {"count":N,"minute":"YYYY-MM-DDTHH:MM","minute_count":M}
// counting ANOMALOUS beats only (see the §17 header note): a new
// device's first beat, or a beat <HB_FAST_BEAT_MS after the same
// device's previous beat. Routine 5-min beats never touch this
// key — no read-modify-write, no cap. When IP_HASH_KEY is unset
// the bucket still counts (raw IP), so the flood cap works in
// both states; only the per-device suppression distinction needs
// the key. When no IP is observed at all (tests, non-CF
// fronting) the bucket is skipped, never lumped.
function hbIpBucketId(env, ip, bucketHash) {
  if (typeof ip !== "string" || !ip) return "";
  if (bucketHash) return "h:" + bucketHash;
  return "ip:" + ip;
}

function hbIpCounterKey(bucketId, day) {
  return "rl:hb-ip:" + bucketId + ":" + day;
}

function hbIpMinuteNow() {
  return new Date().toISOString().slice(0, 16);
}

async function readHbIpCounter(kv, bucketId, day) {
  var raw = await kv.get(hbIpCounterKey(bucketId, day));
  if (!raw) return { count: 0, minute: "", minute_count: 0 };
  try {
    var obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object") {
      return { count: 0, minute: "", minute_count: 0 };
    }
    return {
      count: typeof obj.count === "number" ? obj.count : 0,
      minute: typeof obj.minute === "string" ? obj.minute : "",
      minute_count:
        typeof obj.minute_count === "number" ? obj.minute_count : 0,
    };
  } catch (e) {
    return { count: 0, minute: "", minute_count: 0 };
  }
}

// F-9: length-prefix one canonical field: str(len(f)) + ":" + f.
// len is the UTF-8 BYTE count (JS: TextEncoder().encode(f).length;
// Python: len(f.encode("utf-8")) — identical on both sides, for
// every character including non-BMP emoji. The §15 rule (JS
// String.length / Python len() — UTF-16 units vs code points)
// diverged on any non-BMP character.
function lp(field) {
  var s = field === undefined || field === null ? "" : String(field);
  var n = 0;
  try {
    n = new TextEncoder().encode(s).length;
  } catch (e) {
    n = s.length;
  }
  return String(n) + ":" + s;
}

// A4-H3 (§17): canonical JSON identical to the panel's
// yamen_license.canonical_json — json.dumps(obj, sort_keys=True,
// separators=(",", ":"), ensure_ascii=False). Object keys sorted
// recursively, no whitespace, non-ASCII left raw. (Python escapes
// " \ and control chars the same way JSON.stringify does; floats
// would differ — 1.0 vs 1 — but no signed registry payload carries
// a float.) The panel signs distributor-accounts.json with
// _sign_file: signature = Ed25519 hex over this canonical form
// of the payload WITHOUT the "signature" field.
function canonicalJson(v) {
  if (v === null) return "null";
  if (typeof v === "number") {
    if (!isFinite(v)) return "null";
    return JSON.stringify(v);
  }
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) {
    var parts = [];
    for (var i = 0; i < v.length; i++) parts.push(canonicalJson(v[i]));
    return "[" + parts.join(",") + "]";
  }
  if (typeof v === "object") {
    var keys = Object.keys(v).sort();
    var out = [];
    for (var k = 0; k < keys.length; k++) {
      if (v[keys[k]] === undefined) continue;
      out.push(JSON.stringify(keys[k]) + ":" + canonicalJson(v[keys[k]]));
    }
    return "{" + out.join(",") + "}";
  }
  return "null";
}

// A4-H3 (§17): verify a pushed distributor-accounts.json against
// the owner public key. Returns {ok:true} or {ok:false,
// error}. Enforcement is ENV-GATED: when the dashboard variable
// REGISTRY_OWNER_PUBLIC_KEY is unset/empty, verification is OFF
// and every push is accepted exactly as today (the caller must
// check registrySignatureEnforced() first — this function is only
// reached when the key IS configured). A forged registry pushed
// with a leaked STATS_KEY names the attacker as a distributor
// with HIS signing key and his sealed-box key, and the owner's
// panel would auto-approve and seal codes to him — usable minted
// serials. Verifying the whole-file signature (which the panel
// already produces on every publish via _sign_file) closes that
// path at the registry, the highest-value file (CR-1, registry
// first). The live registry MUST be fetched and verified against
// the pinned owner key BEFORE the dashboard variable is ever set.
function registrySignatureEnforced(env) {
  return !!(
    env &&
    typeof env.REGISTRY_OWNER_PUBLIC_KEY === "string" &&
    env.REGISTRY_OWNER_PUBLIC_KEY.trim()
  );
}

async function verifyRegistrySignature(env, content) {
  var pub = (env.REGISTRY_OWNER_PUBLIC_KEY || "").trim().toLowerCase();
  if (!HEX64.test(pub)) return { ok: false, error: "bad registry signature" };
  if (
    !content ||
    typeof content !== "object" ||
    typeof content.signature !== "string" ||
    !HEX128.test(content.signature)
  ) {
    return { ok: false, error: "bad registry signature" };
  }
  var unsigned = {};
  for (var k in content) {
    if (k !== "signature") unsigned[k] = content[k];
  }
  var good = await ed25519Verify(
    pub,
    content.signature.toLowerCase(),
    canonicalJson(unsigned)
  );
  if (!good) return { ok: false, error: "bad registry signature" };
  return { ok: true };
}

// N-L3: decodeURIComponent that reports failure instead of throwing
// (a bad %-escape in the path used to 500 the request).
function safeDecode(s) {
  try {
    return { ok: true, value: decodeURIComponent(s) };
  } catch (e) {
    return { ok: false, value: "" };
  }
}

// N-L2: parse a JSON POST body with a size cap. The Content-Length
// header (always present for real POSTs) is checked BEFORE parsing
// so an oversized body is refused without ever being read; the
// post-parse serialized-size check is the backstop for chunked
// bodies without a Content-Length. Returns {ok:true, body} or
// {ok:false, error, status}.
async function parseJsonBody(request, maxChars) {
  try {
    if (request.headers && typeof request.headers.get === "function") {
      var cl = request.headers.get("content-length");
      if (typeof cl === "string") {
        var n = parseInt(cl, 10);
        if (!isNaN(n) && n > maxChars) {
          return { ok: false, error: "body too large", status: 413 };
        }
      }
    }
  } catch (e) {}
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return { ok: false, error: "bad json", status: 400 };
  }
  try {
    if (JSON.stringify(body).length > maxChars) {
      return { ok: false, error: "body too large", status: 413 };
    }
  } catch (e) {}
  return { ok: true, body: body };
}

// N-H6 / N-L8: public cached response — short edge cache + ETag.
// The player/panel sends If-None-Match back; a match returns 304
// with no body. The edge cache is what makes a 15-s poll cheap:
// the edge serves the cached copy for s-maxage seconds without
// reaching the worker at all.
function cachedJson(request, data, etag, sMaxage, auth) {
  var headers = {
    "content-type": "application/json",
    "cache-control": "public, s-maxage=" + sMaxage + ", max-age=0",
    etag: '"' + etag + '"',
  };
  if (!auth) {
    headers["access-control-allow-origin"] = "*";
  }
  try {
    var inm = request.headers && typeof request.headers.get === "function"
      ? request.headers.get("if-none-match")
      : null;
    if (typeof inm === "string" && inm.replace(/"/g, "") === etag) {
      return new Response(null, { status: 304, headers: headers });
    }
  } catch (e) {}
  return new Response(JSON.stringify(data), { status: 200, headers: headers });
}

// Cheap ETag from a string (FNV-1a hex) — no crypto needed for a
// cache validator.
function etagOf(s) {
  var h = 0x811c9dc5;
  for (var i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = (h * 0x01000193) >>> 0;
  }
  return ("0000000" + h.toString(16)).slice(-8) + "-" + s.length;
}

var REPORT_SEQ = 0; // process-local sequence (see newReportId)
function newReportId() {
  // Time-ordered id: Date.now() + a process-local sequence + random
  // bits. N-L10: the /activations cursor orders by (received_at,
  // id), so ids must sort the same way as insertion order — a
  // random UUID would order same-millisecond reports arbitrarily
  // and break the "newest first" contract. The sequence breaks
  // same-millisecond ties deterministically within one isolate;
  // the timestamp prefix keeps order across restarts.
  var seq = (REPORT_SEQ++).toString(36);
  var rand = "";
  try {
    if (typeof crypto !== "undefined" && crypto.randomUUID) {
      rand = crypto.randomUUID().slice(0, 8);
    }
  } catch (e) {}
  if (!rand) {
    rand = Math.floor(Math.random() * 0xffffffff).toString(16);
  }
  return Date.now().toString(36) + "-" + seq + "-" + rand;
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
// N-M8: bump() is APPROXIMATE by design — a lost update under
// concurrency or a failed read-back loses one increment. Counters
// are non-critical telemetry (install/open totals); nothing that
// gates an entitlement decision may use them. The install/open
// IP-limit check-then-increment has the same check-then-act
// overshoot: two concurrent counted events can both pass the 20/day
// check and both increment, so the cap can overshoot by one batch
// under concurrency (N-L14). When cf-connecting-ip is absent the
// IP limit is SKIPPED (not lumped into one bucket) — tests and
// non-CF fronting are unlimited on this axis (N-L14).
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
// overflow:true} / {stored:true, repaired:true} / {limited:true,
// reason}. A corrupt stored day list is QUARANTINED and REPAIRED
// (N-L9a): the corrupt blob is saved under an act-corrupt: key and
// the day key is rewritten with the new report, so the type never
// degrades to overflow-only and then 429. The pre-corruption
// entries inside the corrupt blob are unrecoverable (the JSON
// itself is broken) — they stay visible only in the quarantine
// copy for manual inspection.
// N-L9(b): a corrupt overflow key must NOT 500 every report of
// that type. The corrupt blob is quarantined (act-corrupt: key,
// best-effort — a failed quarantine write still proceeds) and a
// fresh overflow list is started, so the type keeps working and
// the evidence is preserved for manual inspection. Returns false
// only when the overflow cap itself is hit.
async function spillActOverflow(kv, day, event, report) {
  var key = actOverflowKey(day, event);
  var list = [];
  var raw = await kv.get(key);
  if (raw) {
    try {
      list = JSON.parse(raw);
      if (!Array.isArray(list)) throw new Error("not an array");
    } catch (e) {
      try {
        await kv.put(
          "act-corrupt:" + day + ":" + event + ":overflow:" + Date.now(),
          raw,
          { expirationTtl: ACT_TTL }
        );
      } catch (e2) {}
      list = [];
    }
  }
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
      // N-L9(a): quarantine the corrupt blob, then REPAIR the day
      // key with a fresh list holding this report — the type must
      // not degrade to overflow-only and then 429. Pre-corruption
      // entries are lost (unparseable JSON); they live on only in
      // the quarantine copy.
      try {
        await kv.put(
          "act-corrupt:" + day + ":" + event + ":" + Date.now(),
          raw,
          { expirationTtl: ACT_TTL }
        );
      } catch (e2) {}
      try {
        await kv.put(key, JSON.stringify([report]), {
          expirationTtl: ACT_TTL,
        });
        return { stored: true, repaired: true };
      } catch (e3) {
        // Repair write failed: fall back to the overflow spill so
        // the report is still preserved and visible.
        // F-8: CHECK the spill result — a false spill (overflow
        // full, or the id already there) means the report is LOST,
        // so never report stored:true for it.
        var spilled = await spillActOverflow(kv, day, event, report);
        if (!spilled) return { stored: false };
        return { stored: true, overflow: true, corrupt: true };
      }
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
    } catch (e) {
      if (attempt === 2) throw e;
      // Re-read fresh and retry (dedup check above prevents a
      // double-append if the put actually landed).
      continue;
    }
    // F-4: verify-after-write — the retry loop above only re-reads
    // when kv.put THROWS, so two concurrent appends could both
    // read list L, both push, both put, and the last writer wins
    // while BOTH callers were told success. Re-read and confirm
    // our id is present; if it is absent (a concurrent writer
    // overwrote us), re-append once on top of the FRESH list and
    // verify again. If it is still absent, report {stored:false}
    // so the caller can retry instead of believing it queued.
    // Cost: +1 read per append (the verify re-read).
    var verified = await actContains(kv, key, report.id);
    if (!verified) {
      var freshRaw = await kv.get(key);
      var freshList = [];
      try {
        freshList = JSON.parse(freshRaw);
        if (!Array.isArray(freshList)) freshList = [];
      } catch (e) {
        freshList = [];
      }
      var alreadyThere = false;
      for (var v = 0; v < freshList.length; v++) {
        if (freshList[v] && freshList[v].id === report.id) {
          alreadyThere = true;
          break;
        }
      }
      // A4-L8 (§17): re-check the type cap against the FRESH list
      // before re-appending — the cap check above ran against the
      // first (stale) read, so a concurrent filler could push the
      // re-append over the cap by one. When the fresh list is
      // already full, spill to overflow instead of overshooting
      // (and report stored:false when even the spill fails).
      // Residual, documented: the alreadyThere guard still depends
      // on the fresh read seeing our earlier write — under KV
      // eventual consistency a stale read misses it and the same
      // report id can appear twice in one day's list.
      if (!alreadyThere && freshList.length >= cap) {
        var reSpilled = await spillActOverflow(kv, day, event, report);
        if (!reSpilled) return { stored: false };
        return { stored: true, overflow: true };
      }
      if (!alreadyThere) freshList.push(report);
      await kv.put(key, JSON.stringify(freshList), {
        expirationTtl: ACT_TTL,
      });
      verified = await actContains(kv, key, report.id);
    }
    if (!verified) return { stored: false };
    return { stored: true };
  }
  return { stored: false };
}

async function actContains(kv, key, id) {
  var raw = await kv.get(key);
  if (!raw) return false;
  var list;
  try {
    list = JSON.parse(raw);
  } catch (e) {
    return false;
  }
  if (!Array.isArray(list)) return false;
  for (var i = 0; i < list.length; i++) {
    if (list[i] && list[i].id === id) return true;
  }
  return false;
}

// Find one queued report by id (M-24 delivery check, CR-2 dedup).
// Scans the newest `days` days for the given event type. N-H5 /
// N-L14: per-type keys FIRST (1 read/day); legacy keys only for
// dates <= LEGACY_CUTOFF_DATE (pre-§14 entries); overflow keys
// only when a flood is indicated for that event (one list() via
// readFloods — cheap — instead of a read per day). Returns the
// entry or null.
async function findActReport(kv, id, event, days) {
  var now = new Date();
  var dayStrs = [];
  for (var d = 0; d < days; d++) {
    dayStrs.push(
      new Date(now.getTime() - d * 86400000).toISOString().slice(0, 10)
    );
  }
  // 1) Per-type keys, newest first.
  for (var i = 0; i < dayStrs.length; i++) {
    var found = await findInKey(kv, actTypeKey(dayStrs[i], event), id);
    if (found) return found;
  }
  // 2) Legacy shared keys, only for pre-§14 dates.
  for (var j = 0; j < dayStrs.length; j++) {
    if (dayStrs[j] > LEGACY_CUTOFF_DATE) continue;
    var legacy = await findInKey(kv, actDayKey(dayStrs[j]), id);
    if (legacy) return legacy;
  }
  // 3) Overflow keys, only when a flood is indicated for this event.
  var floods = await readFloods(kv);
  for (var f = 0; f < floods.length; f++) {
    if (floods[f].event !== event) continue;
    var over = await findInKey(
      kv,
      actOverflowKey(floods[f].date, event),
      id
    );
    if (over) return over;
  }
  return null;
}

async function findInKey(kv, key, id) {
  var raw = await kv.get(key);
  if (!raw) return null;
  var list;
  try {
    list = JSON.parse(raw);
  } catch (e) {
    return null;
  }
  if (!Array.isArray(list)) return null;
  for (var j = 0; j < list.length; j++) {
    if (list[j] && list[j].id === id) return list[j];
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

// Canonical generate_request string (CR-2 contract, N-L11):
// LENGTH-PREFIXED fields in fixed order — lp(distributor) +
// lp(distributor_name) + lp(count) + lp(profile) + lp(months) +
// lp(tier) + lp(timestamp) + lp(request_id), where lp(f) =
// str(len(f)) + ":" + f. This REPLACES the §14 pipe join on both
// sides (panel + worker); no shipped client exists yet.
function generateCanonical(body) {
  return (
    lp(body.distributor) +
    lp(body.distributor_name) +
    lp(body.count) +
    lp(body.profile) +
    lp(body.months) +
    lp(body.tier) +
    lp(body.timestamp) +
    lp(body.request_id)
  );
}

// Ack canonical (N-L11): lp(request_id) + lp(distributor).
function generateAckCanonical(requestId, distributor) {
  return lp(requestId) + lp(distributor);
}

// Shared distributor authentication for generate_request and the
// generate ack (M-24). Returns {ok:true, account} or
// {ok:false, error:"unauthorized"}. N-L5: ALL failures collapse to
// one generic 401 — no username-enumeration or suspension oracle
// (unknown user, suspended, distributor mismatch, missing/unusable
// key, bad signature, missing registry, stale registry —
// indistinguishable from the outside). Legacy unsigned requests
// (no sig/username) are refused outright.
// N-M5: the registry is refused as stale when its updated_at is
// older than REGISTRY_MAX_AGE_DAYS (7 days); a missing or
// unparseable updated_at is also treated as stale (the panel must
// always publish one — panel builder's N-M5 item pushes on every
// change + boot). Registry age is exposed via GET /version so the
// panel can surface a stale push instead of failing silently.
async function authenticateDistributor(kv, body, canonical) {
  if (typeof body.username !== "string" || !body.username) {
    return { ok: false, error: "unauthorized" };
  }
  if (typeof body.sig !== "string" || !HEX128.test(body.sig)) {
    return { ok: false, error: "unauthorized" };
  }
  var reg = await getDistributorAccounts(kv);
  if (!reg) {
    return { ok: false, error: "unauthorized" };
  }
  var updatedMs = Date.parse(reg.updated_at);
  if (
    typeof reg.updated_at !== "string" ||
    isNaN(updatedMs) ||
    Date.now() - updatedMs > REGISTRY_MAX_AGE_DAYS * 86400000
  ) {
    return { ok: false, error: "unauthorized" };
  }
  var account = null;
  for (var i = 0; i < reg.accounts.length; i++) {
    var a = reg.accounts[i];
    if (a && a.username === body.username) {
      account = a;
      break;
    }
  }
  if (!account) return { ok: false, error: "unauthorized" };
  if (account.suspended) return { ok: false, error: "unauthorized" };
  if (account.distributor !== body.distributor) {
    return { ok: false, error: "unauthorized" };
  }
  var pub = distributorSigningKey(account);
  if (!pub) return { ok: false, error: "unauthorized" };
  var good = await ed25519Verify(pub, body.sig, canonical);
  if (!good) return { ok: false, error: "unauthorized" };
  return { ok: true, account: account };
}

// --- Per-distributor daily quota (CR-2, N-M6) ------------------------------
// The quota is DERIVED FROM THE STORED QUEUE — sum of `count`
// across today's queued generate_request entries for the
// distributor — not a separate counter. A separate counter can be
// double-billed when two concurrent same-id requests both pass
// dedup and both append (only one entry survives, but both
// increments land); deriving from the queue makes billing and
// storage the same single write, so double-billing is impossible.
// Residual (N-L14): two concurrent DIFFERENT requests can both
// pass the check and both append, overshooting the cap by one
// batch — KV has no atomic check-and-set, so this is documented,
// not fixed.
async function queuedGenerateCount(kv, distributor, dateStr) {
  var raw = await kv.get(actTypeKey(dateStr, "generate_request"));
  if (!raw) return 0;
  var list;
  try {
    list = JSON.parse(raw);
  } catch (e) {
    return 0;
  }
  if (!Array.isArray(list)) return 0;
  var sum = 0;
  for (var i = 0; i < list.length; i++) {
    if (list[i] && list[i].distributor === distributor) {
      sum += typeof list[i].count === "number" ? list[i].count : 0;
    }
  }
  return sum;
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
  // F-11: request_id must be a UUID (the panel generates UUIDs).
  // A predictable id lets anyone enumerate GET /generate/<id>
  // and harvest sealed ciphertexts / poll in a loop.
  if (
    typeof body.request_id !== "string" ||
    !body.request_id ||
    !UUID_RE.test(body.request_id)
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
  // F-4: the append could not be verified (lost-update race) — the
  // report is NOT queued; 500 so the caller retries (the player
  // re-sends failed reports with queued:true; generate retries are
  // idempotent on request_id).
  if (res.stored === false) {
    return json({ ok: false, error: "server error" }, 500);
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
  // F-4: the append could not be verified (lost-update race) — the
  // report is NOT queued; 500 so the caller retries (the player
  // re-sends failed reports with queued:true; generate retries are
  // idempotent on request_id).
  if (res.stored === false) {
    return json({ ok: false, error: "server error" }, 500);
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
  // F-4: the append could not be verified (lost-update race) — the
  // report is NOT queued; 500 so the caller retries (the player
  // re-sends failed reports with queued:true; generate retries are
  // idempotent on request_id).
  if (res.stored === false) {
    return json({ ok: false, error: "server error" }, 500);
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
  // quota) twice. Dedup window is 35 days = queue retention
  // (N-L14); a retry after 35 days is a new request.
  var existing = await findActReport(
    env.STATS_KV,
    body.request_id,
    "generate_request",
    GEN_DEDUP_DAYS
  );
  if (existing) {
    return json({ ok: true, queued: true, id: body.request_id, dedup: true });
  }
  // Per-distributor daily quota: max 100 serials/day (UTC day),
  // derived from the stored queue (N-M6 — no separate counter, so
  // no double-billing).
  var day = todayUTC();
  var used = await queuedGenerateCount(env.STATS_KV, body.distributor, day);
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
    // N-M10: the signature is NOT stored in the queued report — it
    // served its purpose in authenticateDistributor above, and a
    // replayed signature in a panel-visible queue is a needless
    // artifact. (The 7-day replay freshness window is covered by
    // the 35-day dedup window.)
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
  // F-4: the append could not be verified (lost-update race) — the
  // report is NOT queued; 500 so the caller retries (the player
  // re-sends failed reports with queued:true; generate retries are
  // idempotent on request_id).
  if (res.stored === false) {
    return json({ ok: false, error: "server error" }, 500);
  }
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

function generateProcessedKey(requestId) {
  return "gen-processed:" + requestId;
}

async function handleGenerateDelivery(request, env) {
  var parsed = await parseJsonBody(request, BODY_CAP_GENERATE);
  if (!parsed.ok) {
    return jsonAuth({ ok: false, error: parsed.error }, parsed.status);
  }
  var body = parsed.body;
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
  // refused instead of stored. F-12: scan GEN_DEDUP_DAYS (35),
  // like dedup — the old 30-day scan 404d approvals made on
  // day 31–35 even though the request still exists in the queue.
  // N-M4: when the queue entry is gone because the owner already
  // acked it (deliver-then-ack is the hard ordering rule, but an
  // ack-first panel would otherwise brick the delivery), a
  // gen-processed record left by /activations/ack stands in for
  // the queue entry.
  var queued = await findActReport(
    env.STATS_KV,
    body.request_id,
    "generate_request",
    GEN_DEDUP_DAYS
  );
  if (!queued) {
    var procRaw = await env.STATS_KV.get(
      generateProcessedKey(body.request_id)
    );
    if (procRaw) {
      try {
        var proc = JSON.parse(procRaw);
        if (proc && typeof proc === "object" && proc.distributor) {
          queued = { distributor: proc.distributor };
        }
      } catch (e) {}
    }
  }
  if (!queued) {
    return jsonAuth({ ok: false, error: "unknown request" }, 404);
  }
  if (queued.distributor !== body.distributor) {
    return jsonAuth({ ok: false, error: "distributor mismatch" }, 400);
  }
  var nowIso = new Date().toISOString();
  // A4-L9 (§17): re-read after the put and verify the version +
  // ciphertext actually stored are ours; retry the bump when
  // they are not (two concurrent deliveries for the same request
  // id used to both read N, both write N+1, and both report
  // success while one batch's ciphertext was silently orphaned).
  // After 3 attempts return 500 so the panel retries the
  // delivery instead of believing an orphaned batch landed.
  for (var attempt = 0; attempt < 3; attempt++) {
    var existingRaw = await env.STATS_KV.get(generateKey(body.request_id));
    var version = 1;
    var firstDeliveredAt = null;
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
        // N-L8: same-distributor re-delivery must not silently
        // overwrite — the version + delivered_at tell the
        // distributor the ciphertext changed.
        if (existing && typeof existing === "object") {
          version = (typeof existing.version === "number" ? existing.version : 1) + 1;
          firstDeliveredAt =
            typeof existing.first_delivered_at === "string"
              ? existing.first_delivered_at
              : typeof existing.received_at === "string"
                ? existing.received_at
                : null;
        }
      } catch (e) {
        // Corrupt stored delivery: fall through and overwrite it.
      }
    }
    var delivery = {
      request_id: body.request_id,
      distributor: body.distributor,
      ciphertext: body.ciphertext,
      version: version,
      delivered_at: nowIso,
      first_delivered_at: firstDeliveredAt || nowIso,
      received_at: nowIso,
    };
    await env.STATS_KV.put(
      generateKey(body.request_id),
      JSON.stringify(delivery),
      { expirationTtl: GEN_TTL_SECONDS }
    );
    var storedRaw = await env.STATS_KV.get(generateKey(body.request_id));
    var storedOk = false;
    try {
      var storedDelivery = JSON.parse(storedRaw);
      storedOk =
        !!storedDelivery &&
        storedDelivery.version === version &&
        storedDelivery.ciphertext === body.ciphertext;
    } catch (e) {
      storedOk = false;
    }
    if (storedOk) {
      return jsonAuth({ ok: true, version: version });
    }
    // Not ours — a concurrent delivery won this round; recompute
    // the bump from the fresh read and retry.
  }
  return jsonAuth({ ok: false, error: "delivery conflict" }, 500);
}

async function handleGenerateRead(request, env, requestId) {
  // Public read by design: the ciphertext is a sealed box to the
  // distributor's public key — opaque without his private key —
  // and the request id is an unguessable UUID. 404 until approved.
  // N-L8: edge-cached (s-maxage=60 + ETag) so a polling loop costs
  // the worker almost nothing; a write-backed per-read counter
  // would convert a read flood into a write flood against the
  // 1k/day budget.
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
    version: typeof stored.version === "number" ? stored.version : 1,
    delivered_at: stored.delivered_at || stored.received_at,
    first_delivered_at: stored.first_delivered_at || stored.received_at,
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
  return cachedJson(
    request,
    out,
    // A4-L5 (§17): the etag covers acked + acked_at too — the old
    // etag ignored the ack flag, so a panel polling with
    // If-None-Match got 304 after the ack landed and never learned
    // acked:true changed. The ack key is already read above, so
    // this costs nothing.
    etagOf(
      "gen:" +
        requestId +
        ":" +
        out.version +
        ":" +
        out.delivered_at +
        ":" +
        (out.acked ? "1" : "0") +
        ":" +
        (out.acked_at || "")
    ),
    GEN_READ_S_MAXAGE,
    false
  );
}

// M-24: delivery receipt. POST /generate/<request_id>/ack
// {distributor, username, sig} where sig is the Ed25519 hex
// signature over the length-prefixed request_id + distributor
// (N-L11: lp(request_id) + lp(distributor)), verified against
// the stored accounts file exactly like CR-2.
async function handleGenerateAck(request, env, requestId) {
  var parsed = await parseJsonBody(request, BODY_CAP_GENERATE);
  if (!parsed.ok) {
    return jsonAuth({ ok: false, error: parsed.error }, parsed.status);
  }
  var body = parsed.body;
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
  // F-16: authenticate FIRST, then check delivery existence — the
  // old order (404 for unknown id / 400 for mismatch before auth)
  // let an unauthenticated caller distinguish "no delivery for
  // this id" from "delivery exists".
  var auth = await authenticateDistributor(
    env.STATS_KV,
    body,
    generateAckCanonical(requestId, body.distributor)
  );
  if (!auth.ok) {
    return jsonAuth({ ok: false, error: auth.error }, 401);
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
// N-H1: per-field string caps, raised to the player contract
// (current_title / last_error 200, profile_name 100, last_result
// 200 — everything else 64). Over-long values are TRUNCATED, not
// rejected: a future mismatch degrades to a short title, never a
// dropped device.
var HB_STR_CAPS = {
  current_title: 200,
  last_error: 200,
  profile_name: 100,
  activation_attempt_result: 200,
};
function hbStrCap(name) {
  return HB_STR_CAPS[name] || 64;
}
// Truncate every capped heartbeat string field in place (flat
// forms and the §13 object forms). Called before validation so
// validation never rejects a beat for length.
function truncateHeartbeatStrings(body) {
  // A4-L4 (§17): `v` (the player version, mapped to rec.version)
  // is truncated to 64 like every other field — a long version
  // string used to 400 the whole beat (N-H1 principle violated
  // for one field). validateHeartbeat's "bad v" check below stays
  // as the backstop for a non-string v.
  if (typeof body.v === "string" && body.v.length > 64) {
    body.v = body.v.slice(0, 64);
  }
  for (var i = 0; i < HB_OPT_FIELDS.length; i++) {
    var f = HB_OPT_FIELDS[i];
    if (typeof body[f] === "string" && body[f].length > hbStrCap(f)) {
      body[f] = body[f].slice(0, hbStrCap(f));
    }
  }
  if (typeof body.last_error === "string" && body.last_error.length > 200) {
    body.last_error = body.last_error.slice(0, 200);
  } else if (
    typeof body.last_error === "object" &&
    body.last_error !== null &&
    !Array.isArray(body.last_error)
  ) {
    if (
      typeof body.last_error.message === "string" &&
      body.last_error.message.length > 200
    ) {
      body.last_error.message = body.last_error.message.slice(0, 200);
    }
  }
  if (
    typeof body.activation_attempts === "object" &&
    body.activation_attempts !== null &&
    !Array.isArray(body.activation_attempts) &&
    typeof body.activation_attempts.last_result === "string" &&
    body.activation_attempts.last_result.length > 200
  ) {
    body.activation_attempts.last_result =
      body.activation_attempts.last_result.slice(0, 200);
  }
  if (Array.isArray(body.events)) {
    for (var e = 0; e < body.events.length; e++) {
      if (typeof body.events[e] === "string" && body.events[e].length > 64) {
        body.events[e] = body.events[e].slice(0, 64);
      }
    }
  }
}
var HB_OPT_FIELDS = ["app", "state", "tier", "version", "platform", "device_name", "mac", "play_kind", "lock_state", "trigger", "offline_since", "current_title", "last_error_at", "activation_attempt_result", "reason", "time_source", "profile_name", "update_version"];
var HB_BOOL_FIELDS = ["playing", "update_available", "maintenance_active", "admin_activated", "app_lock_enabled", "kids_locked"];
var HB_NUM_FIELDS = ["profile_slot", "uptime_s", "days_left", "free_grace_days_left", "daily_limit_remaining_min"];

// §13 (2026-12-07): last_error and activation_attempts accept a flat
// form (string / number) or an object form ({message, at} /
// {count, last_result}); both normalise to the same flat stored
// fields (last_error, last_error_at / activation_attempts,
// activation_attempt_result). They are validated and stored
// explicitly, outside the generic loops above. N-H1 caps: the
// string main form is 200 chars (last_error) / the last_result
// extra form is 200 chars; the `at` extra form is a ≤64 ISO stamp.
function validateS13Field(body, name, flat, objKeys) {
  var v = body[name];
  if (v === undefined || v === null) return null;
  var mainCap = name === "last_error" ? 200 : 64;
  if (flat === "string" && typeof v === "string" && v.length <= mainCap) {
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
      if (typeof main !== "string" || main.length > mainCap) return "bad " + name;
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
      (typeof extra !== "string" || extra.length > 200)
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
  // H-16 enums: tier ∈ {free, pro, trial}; state ∈ the 12 states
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
  // N-L6 enums, pinned from license.js: trigger ∈ {periodic,
  // state, launch} (sendHeartbeat call sites); time_source ∈
  // {server, floor, clock} (heartbeatTimeSource()). Reason stays
  // a free string — see the HB enum comment above.
  if (
    body.trigger !== undefined &&
    body.trigger !== null &&
    (typeof body.trigger !== "string" ||
      HB_TRIGGER_ENUM.indexOf(body.trigger) === -1)
  ) {
    return "bad trigger";
  }
  if (
    body.time_source !== undefined &&
    body.time_source !== null &&
    (typeof body.time_source !== "string" ||
      HB_TIME_SOURCE_ENUM.indexOf(body.time_source) === -1)
  ) {
    return "bad time_source";
  }
  for (var i = 0; i < HB_OPT_FIELDS.length; i++) {
    var f = HB_OPT_FIELDS[i];
    if (f === "state" || f === "tier" || f === "trigger" || f === "time_source") {
      continue; // enum-checked above
    }
    if (
      body[f] !== undefined &&
      body[f] !== null &&
      (typeof body[f] !== "string" || body[f].length > hbStrCap(f))
    ) {
      return "bad " + f;
    }
  }
  // N-L6: body.v over 64 is 400, like body.version (consistent —
  // the old code silently dropped an over-long v).
  if (
    body.v !== undefined &&
    body.v !== null &&
    (typeof body.v !== "string" || body.v.length > 64)
  ) {
    return "bad v";
  }
  // N-L6: last_error_at + offline_since must be valid ISO stamps —
  // garbage is rejected, not stored (the panel sorts on them).
  // Same for the object form's `at` (which becomes last_error_at).
  function isoBad(v) {
    return (
      typeof v !== "string" ||
      !ISO_PREFIX.test(v) ||
      isNaN(Date.parse(v))
    );
  }
  if (body.last_error_at !== undefined && body.last_error_at !== null && isoBad(body.last_error_at)) {
    return "bad last_error_at";
  }
  if (body.offline_since !== undefined && body.offline_since !== null && isoBad(body.offline_since)) {
    return "bad offline_since";
  }
  if (
    typeof body.last_error === "object" &&
    body.last_error !== null &&
    !Array.isArray(body.last_error) &&
    body.last_error.at !== undefined &&
    body.last_error.at !== null &&
    isoBad(body.last_error.at)
  ) {
    return "bad last_error";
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
  // N-H1: truncate over-long string fields BEFORE validation so a
  // long title never drops the whole beat.
  truncateHeartbeatStrings(body);
  var err = validateHeartbeat(body);
  if (err) {
    return json({ ok: false, error: err }, 400);
  }
  // F-13: compute the keyed IP bucket hash ONCE per beat (HMAC is
  // async); "" when IP_HASH_KEY is unset or no IP is observed.
  var beatIp = clientIp(request);
  var beatBucketHash = await ipBucketHash(env, beatIp);
  // A4-H1 (§17): global per-IP bucket, checked BEFORE the
  // per-device logic. The counter counts anomalous beats only
  // (new device / fast re-beat); routine 5-min beats never touch
  // it. When no IP is observed the bucket is skipped entirely.
  var hbIpBucket = hbIpBucketId(env, beatIp, beatBucketHash);
  var hbIpDay = todayUTC();
  var hbIpMinute = hbIpMinuteNow();
  var hbIpCounter = { count: 0, minute: "", minute_count: 0 };
  if (hbIpBucket) {
    hbIpCounter = await readHbIpCounter(env.STATS_KV, hbIpBucket, hbIpDay);
    if (
      hbIpCounter.count >= HB_IP_DAY_CAP ||
      (hbIpCounter.minute === hbIpMinute &&
        hbIpCounter.minute_count >= HB_IP_MIN_CAP)
    ) {
      return json({ ok: false, error: "rate limited" }, 429);
    }
  }
  var key = heartbeatKey(body.serial_hash, body.device_id);
  // H-1 (1 beat/min per device, server time) + H-16 (ignore beats
  // whose last_seen is older than the stored one). One extra read
  // per beat; reads are the cheap half of the budget.
  var storedRaw = await env.STATS_KV.get(key);
  var stored = null;
  if (storedRaw) {
    try {
      stored = JSON.parse(storedRaw);
    } catch (e) {
      stored = null;
    }
  }
  // A4-H1 (§17): is this beat anomalous for the per-IP bucket?
  // No stored record = a new device's first beat (the rotation
  // flood's unit); a stored received_at <4 min ago = a fast
  // re-beat. A routine 5-min beat is neither and never touches
  // the counter. Computed here, applied at the put below — a beat
  // that 429s or goes stale below costs no write, so it must not
  // cost a counter increment either.
  var hbIpAnomalous = false;
  if (hbIpBucket) {
    if (!stored || typeof stored !== "object") {
      hbIpAnomalous = true;
    } else if (stored.received_at) {
      var lastBeatMs = Date.parse(stored.received_at);
      if (!isNaN(lastBeatMs) && Date.now() - lastBeatMs < HB_FAST_BEAT_MS) {
        hbIpAnomalous = true;
      }
    }
  }
  if (stored && typeof stored === "object") {
    // F-2: per-device FLOOR first — 1 beat/10 s per device
    // regardless of IP. Without it, alternating two egress IPs
    // defeats the 1/min bucket entirely. The floor is the total
    // write-rate cap the KV budget depends on; the per-IP bucket
    // below is the refinement that stops a forger suppressing
    // the real device.
    if (stored.received_at) {
      var lastMs = Date.parse(stored.received_at);
      if (!isNaN(lastMs) && Date.now() - lastMs < HB_MIN_INTERVAL_FLOOR_MS) {
        return json({ ok: false, error: "rate limited" }, 429);
      }
    }
    // N-H3: per-IP component — the rate limit is per (device, IP),
    // not per device alone. A forged beat from an attacker's IP
    // rate-limits only the attacker's bucket; the real device's
    // beats (different IP) still land. When no IP is observed
    // (tests, non-CF fronting) or no keyed bucket hash can be
    // computed (F-13: IP_HASH_KEY unset), the per-device rule
    // applies. N-H2 merge (below) also means a forged beat cannot
    // erase real fields — it can only overwrite fields it actually
    // sends.
    if (stored.received_at) {
      var lastMs2 = Date.parse(stored.received_at);
      var ip = beatIp;
      // F-13: the bucket hash is an HMAC keyed by IP_HASH_KEY.
      // An empty bucket hash (no key configured, or no IP) means
      // "same bucket" — fall back to the per-device rule.
      var bucketHash = beatBucketHash;
      var sameBucket =
        !ip ||
        !bucketHash ||
        !stored.last_ip_hash ||
        stored.last_ip_hash === bucketHash;
      if (!isNaN(lastMs2) && sameBucket && Date.now() - lastMs2 < HB_MIN_INTERVAL_MS) {
        return json({ ok: false, error: "rate limited" }, 429);
      }
    }
    // N-H4: compare Date.parse() INSTANTS, not strings — a beat
    // with a +05:00 offset is not "older" than a Z-form stamp
    // with a larger wall-clock string.
    if (typeof stored.last_seen === "string") {
      var newMs = Date.parse(body.timestamp);
      var storedMs = Date.parse(stored.last_seen);
      if (!isNaN(newMs) && !isNaN(storedMs) && newMs < storedMs) {
        return json({ ok: true, stale: true });
      }
    }
  }
  // N-H4: normalize last_seen to UTC Z form on write, so stored
  // stamps compare cleanly everywhere (panel sort, stale check).
  var rec = {
    serial_hash: body.serial_hash,
    device_id: body.device_id,
    last_seen: new Date(Date.parse(body.timestamp)).toISOString(),
    received_at: new Date().toISOString(),
    country: countryOf(request),
  };
  // N-H2: merge the incoming beat into the stored record — present
  // fields overwrite, absent fields are kept. The read already
  // happened for the rate/stale checks, so this costs nothing
  // extra. (A corrupt stored record is treated as absent.)
  if (stored && typeof stored === "object") {
    for (var sk in stored) {
      if (sk !== "received_at" && sk !== "country" && sk !== "last_seen") {
        rec[sk] = stored[sk];
      }
    }
  }
  // F-13: remember the keyed IP bucket of this beat for the next
  // check — only when a keyed hash exists. When IP_HASH_KEY is
  // unset, NO IP-derived field is stored at all.
  // A4-L7 (§17): a beat with no keyed hash DELETES a stored
  // last_ip_hash — the merge above copied it in, so without the
  // delete a record created while the key was set keeps its hash
  // visible in /heartbeats after the key is unset or rotated.
  if (beatBucketHash) rec.last_ip_hash = beatBucketHash;
  else delete rec.last_ip_hash;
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
  // A4-L6 (§17): a new last_error that carries no `at` deletes
  // the stored last_error_at — the same rule F-3 already applies
  // to the null case. Otherwise error #2 ("playback stalled")
  // would be displayed with error #1's timestamp. The delete
  // runs ONLY when the beat carries no last_error_at of its own:
  // a flat string sent TOGETHER with an explicit top-level
  // last_error_at (the §13 flat form) keeps that fresh stamp —
  // the HB_OPT_FIELDS loop above already stored it.
  if (typeof body.last_error === "string") {
    rec.last_error = body.last_error;
    if (typeof body.last_error_at !== "string") delete rec.last_error_at;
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
    } else if (typeof body.last_error_at !== "string") {
      delete rec.last_error_at;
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
  // F-3: explicit nulls CLEAR merged fields. The player sends null
  // exactly when a value is not applicable (last_error null when
  // none, offline_since null when back online, grace/limit/slot
  // null when N/A) — with merge, an un-cleared null would leave
  // one error/offline episode displayed forever (until the 30-day
  // TTL). last_error:null also clears last_error_at (a timestamp
  // for an error that no longer exists is stale).
  var NULL_CLEAR_FIELDS = [
    "last_error", "last_error_at", "offline_since",
    "free_grace_days_left", "daily_limit_remaining_min", "profile_slot",
  ];
  for (var n = 0; n < NULL_CLEAR_FIELDS.length; n++) {
    var nf = NULL_CLEAR_FIELDS[n];
    if (body[nf] === null) delete rec[nf];
  }
  if (body.last_error === null) delete rec.last_error_at;
  // A4-H1 (§17): count this beat in the per-IP bucket — ONLY
  // when it is anomalous (new device / fast re-beat, decided
  // above). The increment uses the counter value read at the top
  // of this beat, so two concurrent beats can undercount by one
  // — acceptable for a rate limit (same approximate-counter
  // treatment as N-M8). A routine beat writes nothing here.
  if (hbIpBucket && hbIpAnomalous) {
    var nextMinuteCount =
      hbIpCounter.minute === hbIpMinute
        ? hbIpCounter.minute_count + 1
        : 1;
    try {
      await env.STATS_KV.put(
        hbIpCounterKey(hbIpBucket, hbIpDay),
        JSON.stringify({
          count: hbIpCounter.count + 1,
          minute: hbIpMinute,
          minute_count: nextMinuteCount,
        }),
        { expirationTtl: RL_IP_TTL }
      );
    } catch (e) {
      // A counter-write failure must not fail the beat itself —
      // the beat is telemetry, and the next beat re-reads the
      // counter. (A failed increment only undercounts the bucket.)
    }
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
    // N-H4: sort by Date.parse() instants, not strings.
    var ra = Date.parse(a.last_seen || "");
    var rb = Date.parse(b.last_seen || "");
    if (isNaN(ra)) ra = 0;
    if (isNaN(rb)) rb = 0;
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
var SYNC_MAX_CONTENT_CHARS = 5000000; // A4-M3 (§17): raised 1 MB ->
// 5 MB together with BODY_CAP_SYNC (see there). KV values support
// 25 MB; 5 MB covers years of serials.json growth at the current
// ~500-1,000 bytes per signed record.
var SYNC_MAX_VERSION = 2147483647; // N-M12: versions bounded to <= 2^31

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

// CR-1 worker half: shape-validate content per file name. Shapes
// are pinned from the player's readers (license.js) where the
// player consumes the file; every other allowlisted name is
// validated as a JSON object only (its exact top-level shape was
// not pinned from a reader — see the build report).
//   N-M11: whole-file signature verification is NOT done
//   worker-side. The player's verify-if-present already rejects
//   tampered enforcement files, and worker-side verification would
//   need an owner-pubkey binding configured in wrangler.toml plus
//   a per-file signature-envelope canonicalization — neither
//   exists today, and a mismatch would brick legitimate pushes.
//   The public key is public, not secret; the blocker is the
//   binding + envelope, not secrecy.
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
  // Pinned shapes (license.js readers):
  //  revoked.json — {revoked: [...]} (isRevoked reads .revoked)
  //  activations.json — {activations: [...]}
  //  banned.json / banned-macs.json — {banned|banned_devices|
  //    devices: [...]} (isBanned reads those keys)
  //  suspended.json — {entries: [{target, kind, reason, until}]}
  //  programs.json — {programs: {<key>: bool|{killed,...}}}
  //  kill-switch.json — {kill_switch?: bool, programs?: {...}}
  //  remote-config.json — {programs?: {...}} (applyRemoteConfig)
  //  free-period.json — {free_until?: string} (legacy)
  //  prices.json — {plans?: {...}} ({"plans":{"individual":[...]}})
  //  resets.json — {resets?: {<hash>: {...}}} (checkLock/checkReset)
  //  locks.json — {locks?: {<hash>: {hash, ...}}}
  //  contact.json — {whatsapp?, whatsapp2?, email?} (getContact)
  //  announcements.json — {announcements?: [...]} OR a top-level
  //    array (getAnnouncements accepts both)
  //  maintenance.json — {enabled?: bool, ...} (normalizeMaintenance)
  //  unlocks.json — {unlocks?: {<hash>: {id, at, by}}}
  function optArray(c, keys) {
    for (var i = 0; i < keys.length; i++) {
      if (
        c[keys[i]] !== undefined &&
        c[keys[i]] !== null &&
        !Array.isArray(c[keys[i]])
      ) {
        return "bad content: " + keys[i] + " must be an array";
      }
    }
    return null;
  }
  function optObject(c, keys) {
    for (var j = 0; j < keys.length; j++) {
      if (
        c[keys[j]] !== undefined &&
        c[keys[j]] !== null &&
        (typeof c[keys[j]] !== "object" || Array.isArray(c[keys[j]]))
      ) {
        return "bad content: " + keys[j] + " must be an object";
      }
    }
    return null;
  }
  function optStringField(c, keys) {
    for (var k = 0; k < keys.length; k++) {
      if (
        c[keys[k]] !== undefined &&
        c[keys[k]] !== null &&
        typeof c[keys[k]] !== "string"
      ) {
        return "bad content: " + keys[k] + " must be a string";
      }
    }
    return null;
  }
  if (name === "revoked.json") return optArray(content, ["revoked"]);
  if (name === "activations.json") {
    return optArray(content, ["activations"]);
  }
  if (name === "banned.json" || name === "banned-macs.json") {
    return optArray(content, ["banned", "banned_devices", "devices"]);
  }
  if (name === "suspended.json") return optArray(content, ["entries"]);
  if (name === "programs.json") return optObject(content, ["programs"]);
  if (name === "kill-switch.json") {
    if (
      content.kill_switch !== undefined &&
      content.kill_switch !== null &&
      typeof content.kill_switch !== "boolean"
    ) {
      return "bad content: kill_switch must be a boolean";
    }
    return optObject(content, ["programs"]);
  }
  if (name === "remote-config.json") {
    return optObject(content, ["programs"]);
  }
  if (name === "free-period.json") {
    return optStringField(content, ["free_until"]);
  }
  if (name === "prices.json") return optObject(content, ["plans"]);
  if (name === "resets.json") return optObject(content, ["resets"]);
  if (name === "locks.json") return optObject(content, ["locks"]);
  if (name === "contact.json") {
    return optStringField(content, ["whatsapp", "whatsapp2", "email"]);
  }
  if (name === "announcements.json") {
    // F-15: a top-level ARRAY is legitimate (getAnnouncements
    // accepts it); the object form is checked for the announcements
    // key when present.
    if (Array.isArray(content)) return null;
    return optArray(content, ["announcements"]);
  }
  if (name === "maintenance.json") {
    if (
      content.enabled !== undefined &&
      content.enabled !== null &&
      typeof content.enabled !== "boolean"
    ) {
      return "bad content: enabled must be a boolean";
    }
    return null;
  }
  if (name === "unlocks.json") return optObject(content, ["unlocks"]);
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
  // A4-M1 side note (§17): check header/?key= auth BEFORE parsing
  // the body, so a wrong-key caller with malformed JSON gets 401
  // (auth failure) instead of 400 "bad json". The body key is
  // still honoured — if header/query auth fails, the body is
  // parsed and syncAuthorized (which also checks body.key) runs;
  // a malformed body at that point cannot carry a key, so it is
  // 401, not 400. An oversized body is still refused 413 by
  // parseJsonBody before any of this (a size guard, not a leak).
  var headerAuth = false;
  try {
    var preUrl = new URL(request.url);
    if (env.STATS_KEY && preUrl.searchParams.get("key") === env.STATS_KEY) {
      headerAuth = true;
    } else if (
      env.STATS_KEY &&
      request.headers &&
      typeof request.headers.get === "function" &&
      request.headers.get("X-STATS-KEY") === env.STATS_KEY
    ) {
      headerAuth = true;
    }
  } catch (e) {}
  var parsed = await parseJsonBody(request, BODY_CAP_SYNC);
  if (!parsed.ok) {
    // A malformed body cannot carry a body key, so without
    // header/query auth it is 401 (auth failure), not 400. An
    // oversized body stays 413 either way — a legitimate caller
    // with a body key and an oversized push must still see the
    // size error, not an auth error.
    if (!headerAuth && parsed.error === "bad json") {
      return jsonAuth({ ok: false, error: "unauthorized" }, 401);
    }
    return jsonAuth({ ok: false, error: parsed.error }, parsed.status);
  }
  var body = parsed.body;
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
  // N-M12: versions are bounded to a sane range (1..2^31).
  if (
    typeof body.version !== "number" ||
    !Number.isInteger(body.version) ||
    body.version < 1 ||
    body.version > SYNC_MAX_VERSION
  ) {
    return jsonAuth({ ok: false, error: "bad version" }, 400);
  }
  if (
    !body.content ||
    typeof body.content !== "object" ||
    // F-15: announcements.json may be a top-level ARRAY (the player
    // accepts an array form) — exempt it from the object-only check.
    // validateSyncContent below checks the array's shape.
    (Array.isArray(body.content) && name !== "announcements.json")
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
  var stored = null;
  if (raw) {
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
      // N-M3: a same-version re-push with IDENTICAL content is
      // idempotent (200) — it lets a panel retry after a partial
      // failure (e.g. registry written, file write lost) re-land
      // the missing half. A same-version re-push with DIFFERENT
      // content is still a 400: the monotonic guard stands.
      if (
        body.version === stored.version &&
        stored.content &&
        JSON.stringify(stored.content) === contentStr
      ) {
        // Fall through and re-do the writes below (file +
        // registry/vector) so the retry heals the partial state.
      } else {
        return jsonAuth({ ok: false, error: "stale version" }, 400);
      }
    }
  }
  if (isDistAccts) {
    // A4-H3 (§17): when the dashboard variable
    // REGISTRY_OWNER_PUBLIC_KEY is configured, the pushed registry
    // must carry a valid whole-file owner signature (panel
    // _sign_file envelope) or the push is refused — BEFORE any
    // write lands, registry or file. When the variable is unset
    // the push is accepted exactly as today (env-gated, off by
    // default); the live registry must be fetched and verified
    // against the pinned owner key before the variable is set.
    if (registrySignatureEnforced(env)) {
      var sigCheck = await verifyRegistrySignature(env, body.content);
      if (!sigCheck.ok) {
        return jsonAuth({ ok: false, error: sigCheck.error }, 400);
      }
    }
    // N-M3: registry BEFORE the file — a failed push never leaves
    // a file without a registry (the old order wrote the file
    // first, so a registry-write failure left the push stuck:
    // the file version was stored, the retry hit "stale version",
    // and the registry never landed). With the registry first, a
    // retry after a file-write failure passes the stale check
    // (file version not stored yet) and re-lands both; with the
    // idempotent re-push above, a retry after BOTH landed is a
    // harmless no-op re-write.
    var redacted = redactDistributorAccounts(body.content);
    await putWithRetry(
      kv,
      DIST_ACCTS_KEY,
      JSON.stringify(redacted.registry)
    );
    await kv.put(
      key,
      JSON.stringify({
        name: name,
        version: body.version,
        updated_at: new Date().toISOString(),
        content: body.content,
      })
    );
    // Registry for CR-2 (redacted) + as-pushed copy for the
    // key-gated GET. NOT added to the player version vector.
    return jsonAuth({
      ok: true,
      name: name,
      version: body.version,
      accounts_stored: redacted.registry.accounts.length,
      stripped_password_hashes: redacted.stripped,
    });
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
  // Keep the single-key version vector in step with the file.
  // N-M2: verify-and-retry — after each vector write, re-read
  // and check OUR entry landed; a concurrent push to another
  // file can otherwise overwrite the vector and silently drop
  // our entry (last-writer-wins on one key). Retried up to 5
  // times with a fresh re-read each time; KV's eventual
  // consistency can only cause a harmless extra retry (the
  // merge is idempotent), never a lost version.
  // A4-M4 (§17): after the loop, ONE final read — if our entry
  // is still unconfirmed, return 500 (not 200) so the panel
  // retries. The file itself IS stored; the idempotent
  // same-version re-push heals the vector entry. The old code
  // returned success on this exit path, so a lost version was
  // silent — the header's "never a lost version" claim was
  // overstated for exactly this path.
  var vectorConfirmed = false;
  for (var attempt = 0; attempt < 5; attempt++) {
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
    } catch (e) {
      if (attempt === 4) throw e;
      continue;
    }
    try {
      var back = JSON.parse((await kv.get(SYNC_VECTOR_KEY)) || "{}");
      if (back && back[name] === body.version) {
        vectorConfirmed = true;
        break;
      }
    } catch (e) {}
    // Not confirmed — loop and re-merge.
  }
  if (!vectorConfirmed) {
    try {
      var finalBack = JSON.parse((await kv.get(SYNC_VECTOR_KEY)) || "{}");
      if (finalBack && finalBack[name] === body.version) {
        vectorConfirmed = true;
      }
    } catch (e) {}
  }
  if (!vectorConfirmed) {
    return jsonAuth({ ok: false, error: "vector not confirmed" }, 500);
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
  // N-H6: short edge cache + ETag — the player polls every 15 s,
  // and an unchanged poll should cost no KV read at the edge.
  var body = { ok: true, versions: versions };
  return cachedJson(
    request,
    body,
    etagOf(JSON.stringify(versions)),
    SYNC_S_MAXAGE,
    false
  );
}

// N-M1: STATS_KEY-gated DELETE /sync/<name> — clears a corrupt
// key so a fresh push can land. Deletes lic:<name> + its vector
// entry (and the dist-accts registry when the name is
// distributor-accounts.json). 404 when the file is absent.
async function handleSyncDelete(request, env, name) {
  if (!authorized(request, env)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  if (!SYNC_NAME.test(name)) {
    return jsonAuth({ ok: false, error: "bad name" }, 400);
  }
  var lower = name.toLowerCase();
  var isDistAccts = lower === DIST_ACCTS_NAME;
  if (!isDistAccts && SYNC_ALLOWLIST.indexOf(lower) === -1) {
    return jsonAuth({ ok: false, error: "name not allowed" }, 400);
  }
  var kv = env.STATS_KV;
  var existing = await kv.get(syncKey(lower));
  if (!existing) {
    return jsonAuth({ ok: false, error: "not found" }, 404);
  }
  await kv.delete(syncKey(lower));
  if (isDistAccts) {
    try {
      await kv.delete(DIST_ACCTS_KEY);
    } catch (e) {}
  } else {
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
      if (vector[lower] === undefined) break;
      delete vector[lower];
      try {
        await kv.put(SYNC_VECTOR_KEY, JSON.stringify(vector));
        break;
      } catch (e) {
        if (attempt === 2) throw e;
      }
    }
  }
  return jsonAuth({ ok: true, deleted: true, name: lower });
}

// N-L1: GET /version — build version + capability flags + the
// distributor registry's age (N-M5), so the coordinator can verify
// the live URL serves the new worker and the panel can surface a
// stale registry push. Public, no secrets.
// A4-H2 (§17): heartbeat_ip_bucket reports whether the per-IP
// bucket is ACTIVE — true only when IP_HASH_KEY is configured in
// the dashboard. When false, heartbeat protection is degraded
// (per-device checks only; a forger can suppress the real device).
// A4-H3 (§17): registry_signature_enforced reports whether
// registry pushes are signature-verified (true only when the
// dashboard variable REGISTRY_OWNER_PUBLIC_KEY is set).
// A4-H1 (§17): heartbeat_ip_cap reports the bucket limits.
// A4-L10 (§17): edge-cached s-maxage=60 + ETag — the only
// fast-moving part is distributor_registry.age_days, which
// changes once a day, so a 60 s staleness on a deploy check is
// harmless. (After a fresh deploy, allow up to 60 s before the
// new version shows at the edge.)
var VERSION_S_MAXAGE = 60;
async function handleVersion(request, env) {
  var reg = await getDistributorAccounts(env.STATS_KV);
  var registry = { present: false, updated_at: null, age_days: null };
  if (reg) {
    registry.present = true;
    registry.updated_at =
      typeof reg.updated_at === "string" ? reg.updated_at : null;
    var ms = Date.parse(reg.updated_at);
    if (!isNaN(ms)) {
      registry.age_days = Math.max(
        0,
        Math.floor((Date.now() - ms) / 86400000)
      );
    }
  }
  var body = {
    ok: true,
    version: WORKER_VERSION,
    build: WORKER_BUILD_DATE,
    capabilities: WORKER_CAPABILITIES,
    distributor_registry: registry,
    heartbeat_ip_bucket: !!(
      env &&
      typeof env.IP_HASH_KEY === "string" &&
      env.IP_HASH_KEY
    ),
    heartbeat_ip_cap: {
      day_limit: HB_IP_DAY_CAP,
      per_minute_limit: HB_IP_MIN_CAP,
      counts: "anomalous beats only (new-device first beats + beats under 4 min after the same device's previous beat)",
    },
    actreq_list_ip_cap: {
      per_minute_limit: ACTREQ_LIST_IP_MIN_CAP,
      counts: "authed GET /activations/requests calls only",
    },
    registry_signature_enforced: registrySignatureEnforced(env),
  };
  return cachedJson(
    request,
    body,
    etagOf(
      WORKER_VERSION +
        ":" +
        (registry.updated_at || "") +
        ":" +
        (body.heartbeat_ip_bucket ? "1" : "0") +
        ":" +
        (body.registry_signature_enforced ? "1" : "0")
    ),
    VERSION_S_MAXAGE,
    false
  );
}

async function handleSyncFile(request, env, name) {
  if (!SYNC_NAME.test(name)) {
    return json({ ok: false, error: "bad name" }, 400);
  }
  var lower = name.toLowerCase();
  // L-20: distributor-accounts.json is NOT publicly servable — it
  // carries password hashes as published today. STATS_KEY holders
  // get the as-pushed copy; everyone else gets a plain 404.
  // A4-M1 (§17): a key that was PRESENTED but is wrong gets 401
  // (so the panel can tell "my key is wrong" from "the file was
  // never published" — the diagnostic the deploy-order gate needs),
  // and 404 only when NO key was presented at all. An anonymous
  // prober still learns nothing. Both responses are header-identical
  // (jsonAuth style, no CORS either way) — the old code leaked the
  // distinction through the access-control-allow-origin header.
  if (lower === DIST_ACCTS_NAME) {
    if (!authorized(request, env)) {
      var presentedKey = false;
      try {
        var qk = new URL(request.url).searchParams.get("key");
        if (qk !== null && qk !== "") presentedKey = true;
      } catch (e) {}
      try {
        if (
          request.headers &&
          typeof request.headers.get === "function" &&
          request.headers.get("X-STATS-KEY") !== null &&
          request.headers.get("X-STATS-KEY") !== ""
        ) {
          presentedKey = true;
        }
      } catch (e2) {}
      if (presentedKey) {
        return jsonAuth({ ok: false, error: "unauthorized" }, 401);
      }
      return jsonAuth({ ok: false, error: "not found" }, 404);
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
  // N-H6: short edge cache + ETag (version is the validator — a
  // changed file always has a bumped version).
  return cachedJson(
    request,
    {
      ok: true,
      name: stored.name,
      version: stored.version,
      updated_at: stored.updated_at,
      content: stored.content,
    },
    etagOf(lower + ":" + stored.version),
    SYNC_S_MAXAGE,
    false
  );
}

async function handlePing(request, env) {
  var parsed = await parseJsonBody(request, BODY_CAP_PING);
  if (!parsed.ok) {
    return json({ ok: false, error: parsed.error }, parsed.status);
  }
  var body = parsed.body;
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
  var wantFloods = url.searchParams.get("floods") === "1";
  var kv = env.STATS_KV;
  // N-M9: /stats is cached 1 hour in KV (A4-M6, §17 — was 15 min),
  // keyed PER days value
  // (stats:cache:<days>) — the old single key cached the 30-day
  // aggregate and served it sliced, which was correct but hid the
  // cost. The uncached computation costs 1 + `days` lists + reads
  // (31 lists at days=30 — the old "~15 lists" comment was wrong).
  // N-L13: floods are computed (1 list) only when ?floods=1 — a
  // plain stats pull no longer pays for the flood scan.
  var cacheKey = STATS_CACHE_KEY + ":" + days;
  var agg = null;
  var cached = await kv.get(cacheKey);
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
    // N-M9: compute only the requested `days` (oldest first),
    // not always 30.
    var byDay = [];
    var now = new Date();
    for (var d = days - 1; d >= 0; d--) {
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
    // A4-H1 (§17): expose the heartbeat per-IP bucket counters
    // here (authed, cached with the aggregates) so a false
    // positive is visible: how many IPs have anomalous beats
    // today, the highest anomalous count, and how many IPs are
    // at the day cap. No IP or bucket hash is exposed — counts
    // only. Costs 1 list + 1 read per IP with a counter today
    // (a handful), only on an uncached computation.
    var hbIpAgg = { ips: 0, max_day_count: 0, capped_ips: 0, day_limit: HB_IP_DAY_CAP, per_minute_limit: HB_IP_MIN_CAP };
    try {
      var hbIpKeys = await listAll(kv, "rl:hb-ip:");
      var todayPrefix = ":" + todayUTC();
      for (var hi = 0; hi < hbIpKeys.length; hi++) {
        var hk = hbIpKeys[hi].name;
        if (hk.indexOf(todayPrefix, hk.length - todayPrefix.length) === -1) {
          continue;
        }
        var hbRaw = await kv.get(hk);
        if (!hbRaw) continue;
        var hbObj = null;
        try {
          hbObj = JSON.parse(hbRaw);
        } catch (e) {
          continue;
        }
        if (!hbObj || typeof hbObj.count !== "number") continue;
        hbIpAgg.ips++;
        if (hbObj.count > hbIpAgg.max_day_count) {
          hbIpAgg.max_day_count = hbObj.count;
        }
        if (hbObj.count >= HB_IP_DAY_CAP) hbIpAgg.capped_ips++;
      }
    } catch (e) {
      // Counter aggregation must not fail the stats read.
    }
    agg.heartbeat_ip = hbIpAgg;
    try {
      await kv.put(cacheKey, JSON.stringify(agg), {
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
  var out = {
    ok: true,
    totals: agg.totals,
    by_country: countriesPage,
    by_day: agg.by_day,
    next_cursor: nextCursor,
  };
  if (agg.heartbeat_ip) out.heartbeat_ip = agg.heartbeat_ip;
  if (wantFloods) out.floods = await readFloods(kv);
  return jsonAuth(out);
}

// N-L10: /activations cursor is an opaque (received_at, id) pair,
// base64url-encoded JSON {"r": "<received_at>", "i": "<id>"} —
// the next page starts strictly after that entry in the
// newest-first order (received_at desc, id desc). Offset cursors
// were unstable: an ack between pages shifted every later page.
function encodeActCursor(receivedAt, id) {
  try {
    var s = JSON.stringify({ r: receivedAt, i: id });
    if (typeof Buffer !== "undefined") {
      return Buffer.from(s, "utf8").toString("base64url");
    }
    // Workers runtime: btoa on a UTF-8 string.
    var bytes = new TextEncoder().encode(s);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  } catch (e) {
    return "";
  }
}

function decodeActCursor(raw) {
  if (!raw) return null; // no cursor = first page
  try {
    var s;
    if (typeof Buffer !== "undefined") {
      s = Buffer.from(raw, "base64url").toString("utf8");
    } else {
      var bin = atob(raw.replace(/-/g, "+").replace(/_/g, "/"));
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      s = new TextDecoder().decode(bytes);
    }
    var obj = JSON.parse(s);
    if (
      !obj ||
      typeof obj !== "object" ||
      typeof obj.r !== "string" ||
      typeof obj.i !== "string"
    ) {
      return { bad: true };
    }
    return obj;
  } catch (e) {
    return { bad: true };
  }
}

async function handleActivations(request, env) {
  if (!authorized(request, env)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  var url = new URL(request.url);
  var limitRaw = parseInt(url.searchParams.get("limit") || "", 10);
  var limit = isNaN(limitRaw) || limitRaw < 1 ? 100 : Math.min(limitRaw, 500);
  var cursorRaw = url.searchParams.get("cursor") || "";
  var cursor = decodeActCursor(cursorRaw);
  if (cursor && cursor.bad) {
    return jsonAuth({ ok: false, error: "bad cursor" }, 400);
  }
  var days = parseDaysParam(url, 30, 30);
  var eventFilter = url.searchParams.get("event") || "";
  if (eventFilter && ACT_EVENTS.indexOf(eventFilter) === -1) {
    return jsonAuth({ ok: false, error: "bad event" }, 400);
  }
  var wantFloods = url.searchParams.get("floods") === "1";
  var kv = env.STATS_KV;
  // N-H5: newest days first, stop scanning once the page is full —
  // a quiet queue still scans at most `days` day-keys, and a busy
  // one usually stops after today. Per-type keys FIRST (hot path);
  // legacy keys only for pre-§14 dates (<= LEGACY_CUTOFF_DATE)
  // and only while the page is not full; overflow keys only when
  // a flood is indicated for the scanned dates (one list() via
  // readFloods first — cheap — instead of a read per day). The
  // old code scanned legacy + overflow keys on every day of the
  // hot path (~270 reads on a quiet 30-day queue).
  var all = [];
  var now = new Date();
  var dayStrs = [];
  for (var d = 0; d < days; d++) {
    dayStrs.push(
      new Date(now.getTime() - d * 86400000).toISOString().slice(0, 10)
    );
  }
  var types = eventFilter ? [eventFilter] : ACT_EVENTS;
  function pushList(list, keyName, overflow) {
    for (var j = 0; j < list.length; j++) {
      var item = list[j];
      if (!item || typeof item !== "object") continue;
      var ev = item.event || "activate";
      if (eventFilter && ev !== eventFilter) continue;
      if (overflow) item = Object.assign({}, item, { overflow: true });
      all.push(item);
    }
  }
  async function readKey(keyName) {
    var raw = await kv.get(keyName);
    if (!raw) return;
    var list;
    try {
      list = JSON.parse(raw);
    } catch (e) {
      return;
    }
    if (!Array.isArray(list)) return;
    pushList(list, keyName, isOverflowKey(keyName));
  }
  // F-14: per-day interleaved collection, newest day first.
  // The old code read ALL per-type keys for all days, then ALL
  // legacy keys, then overflow — and early-exited at day
  // granularity on the per-type pass alone. A cursor pointing
  // into day N could therefore fall outside the early-exit
  // window: page 2 came back EMPTY (not wrong, but the owner
  // could not page past the first screen). Now: after each day,
  // sort what we have and stop ONLY when the cursor is located
  // (exact match, or the insertion point = first entry strictly
  // older than the cursor) AND more than `limit` entries follow
  // it — or when the days window is exhausted. Without a cursor
  // the same rule applies with the insertion point at the top
  // (stop once limit+1 entries are in hand). Legacy keys are
  // read for their day (pre-§14 dates only); overflow keys for
  // their day only when a flood is indicated for it (the flood
  // list is fetched lazily once, and reused for the ?floods=1
  // response field).
  var floodsSeen = null;
  async function floodsFor(day, event) {
    if (floodsSeen === null) floodsSeen = await readFloods(kv);
    for (var fi = 0; fi < floodsSeen.length; fi++) {
      if (floodsSeen[fi].date === day && floodsSeen[fi].event === event) {
        return true;
      }
    }
    return false;
  }
  function sortAll() {
    // Newest first by (received_at, id) — a deterministic total
    // order, so the (received_at, id) cursor is stable across acks.
    // Reverse first so reports sharing the same received_at still
    // come out newest-first (stable sort keeps the reversed
    // insertion order).
    all.reverse();
    all.sort(function (a, b) {
      var ra = a.received_at || a.timestamp || "";
      var rb = b.received_at || b.timestamp || "";
      if (ra < rb) return 1;
      if (ra > rb) return -1;
      var ia = a.id || "";
      var ib = b.id || "";
      if (ia < ib) return 1;
      if (ia > ib) return -1;
      return 0;
    });
  }
  // Index of the first entry strictly older than the cursor in
  // newest-first order (i.e. where the next page starts), or -1
  // when the cursor is not yet located in the collected entries.
  function cursorIndex() {
    if (!cursor) return 0;
    for (var ci = 0; ci < all.length; ci++) {
      var ca = all[ci].received_at || all[ci].timestamp || "";
      var cb = all[ci].id || "";
      if (ca < cursor.r || (ca === cursor.r && cb < cursor.i)) {
        return ci;
      }
    }
    return -1;
  }
  for (var di = 0; di < dayStrs.length; di++) {
    for (var ti = 0; ti < types.length; ti++) {
      await readKey(actTypeKey(dayStrs[di], types[ti]));
    }
    if (dayStrs[di] <= LEGACY_CUTOFF_DATE) {
      await readKey(actDayKey(dayStrs[di]));
    }
    // A4-M5 (§17): the flood scan is LAZY — once the page after
    // the cursor is already full from per-type + legacy keys,
    // break WITHOUT touching the overflow keys (the old code
    // called floodsFor() for every day first, paying 1 list per
    // call even when the caller never asked for floods). A quiet
    // queue still scans (overflow entries are real queue entries
    // and belong on the page), and ?floods=1 still gets the full
    // list from the reuse-or-scan at the end below.
    sortAll();
    var earlyIdx = cursorIndex();
    if (earlyIdx !== -1 && all.length - earlyIdx > limit) break;
    for (var oi = 0; oi < types.length; oi++) {
      if (await floodsFor(dayStrs[di], types[oi])) {
        await readKey(actOverflowKey(dayStrs[di], types[oi]));
      }
    }
    sortAll();
    var cIdx = cursorIndex();
    // Stop when the page after the cursor is fully in hand
    // (limit+1 entries follow the cursor), or — with no cursor —
    // once limit+1 entries are collected.
    if (cIdx !== -1 && all.length - cIdx > limit) break;
  }
  // The sort above already ran after the last day read; sort once
  // more in case the loop ended on the first day without a sort.
  sortAll();
  // Apply the cursor: entries strictly after (received_at, id) in
  // the newest-first order.
  var start = 0;
  if (cursor) {
    var found = cursorIndex();
    start = found === -1 ? all.length : found;
  }
  var pageItems = all.slice(start, start + limit + 1);
  var hasMore = pageItems.length > limit;
  var slice = pageItems.slice(0, limit);
  var nextCursor = null;
  if (hasMore && slice.length) {
    var last = slice[slice.length - 1];
    nextCursor = encodeActCursor(
      last.received_at || last.timestamp || "",
      last.id || ""
    );
  }
  var out = { ok: true, activations: slice, next_cursor: nextCursor };
  if (wantFloods) {
    // Reuse the flood scan from step 3 when it ran; otherwise scan now.
    out.floods = floodsSeen !== null ? floodsSeen : await readFloods(kv);
  }
  return jsonAuth(out);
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
  var parsed = await parseJsonBody(request, BODY_CAP_PARENTAL);
  if (!parsed.ok) {
    return json({ ok: false, error: parsed.error }, parsed.status);
  }
  var body = parsed.body;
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
  // N-L7(e): rate-limit POST /parental NOW (lands with any worker
  // change, regardless of the H-17 deferral). Without it, anyone
  // who knows a public serial hash can burn the 1k/day write
  // budget and flap the rules. Caps: 10 saves per serial_hash
  // per day + 20 per IP per day (429 over). The counters are
  // approximate (bump(), N-M8) — a one-batch overshoot under
  // concurrency is acceptable for a rate limit.
  var kv = env.STATS_KV;
  var day = todayUTC();
  var hashCount = parseInt(
    (await kv.get("rl:parental:" + body.serial_hash + ":" + day)) || "0",
    10
  ) || 0;
  if (hashCount >= PARENTAL_PER_HASH_DAY) {
    return json({ ok: false, error: "rate limited" }, 429);
  }
  var ip = clientIp(request);
  var ipCount = 0;
  var ipKey = ip ? "rl:parental-ip:" + ip + ":" + day : null;
  if (ipKey) {
    ipCount = parseInt((await kv.get(ipKey)) || "0", 10) || 0;
    if (ipCount >= PARENTAL_PER_IP_DAY) {
      return json({ ok: false, error: "rate limited" }, 429);
    }
  }
  // One KV write per save. Stores exactly the validated fields sent.
  // Parental keys stay persistent by design (M-25).
  await env.STATS_KV.put(
    parentalKey(body.serial_hash),
    JSON.stringify({ rules: body.rules, updated_at: new Date().toISOString() })
  );
  await kv.put("rl:parental:" + body.serial_hash + ":" + day, String(hashCount + 1), {
    expirationTtl: RL_IP_TTL,
  });
  if (ipKey) {
    await kv.put(ipKey, String(ipCount + 1), { expirationTtl: RL_IP_TTL });
  }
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
  var parsed = await parseJsonBody(request, BODY_CAP_ACK);
  if (!parsed.ok) {
    return jsonAuth({ ok: false, error: parsed.error }, parsed.status);
  }
  var body = parsed.body;
  if (!env.STATS_KEY) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  // A4-M2 (§17): uniform auth — ?key= is accepted here like on
  // every other authed endpoint (authorized() covers ?key= and
  // the X-STATS-KEY header); the body key stays accepted too.
  // The old code checked body.key / header only, so a panel
  // sending ?key= got a confusing 401 on ack alone.
  var keyOk = authorized(request, env) || body.key === env.STATS_KEY;
  if (!keyOk) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  if (!Array.isArray(body.ids)) {
    return jsonAuth({ ok: false, error: "bad ids" }, 400);
  }
  // N-L9(d): ack must reject non-string ids (400) instead of
  // silently returning acked:0 for them.
  for (var ni = 0; ni < body.ids.length; ni++) {
    if (typeof body.ids[ni] !== "string") {
      return jsonAuth({ ok: false, error: "bad ids" }, 400);
    }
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
    want[body.ids[i]] = true;
  }
  var kv = env.STATS_KV;
  var acked = 0;
  // F-7: ackedIds is the string set of ids counted in THIS call
  // (drives the gen-processed records below — only newly-counted
  // generate_request ids get a record).
  var ackedIds = {};
  var processedGen = []; // N-M4: generate_request entries acked here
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
      var ackedItems = []; // items newly counted for this key
      for (var j = 0; j < list.length; j++) {
        var item = list[j];
        if (!item || typeof item !== "object") {
          kept.push(item);
          continue;
        }
        var ev = item.event || "activate";
        // F-7: track acked ids in a STRING SET. The old code used
        // ackedHere.indexOf(fitem) in the re-read branch — reference
        // equality on objects freshly JSON.parse'd — which NEVER
        // matches, so a report acked in the first pass was re-acked
        // after the re-read and counted twice (double-counted
        // generation receipts, inflated acked counts).
        if (want[item.id] && (!eventFilter || ev === eventFilter)) {
          if (!ackedIds[item.id]) {
            acked++;
            ackedIds[item.id] = true;
            ackedItems.push(item);
          }
        } else {
          kept.push(item);
        }
      }
      if (kept.length !== list.length) {
        // N-L9(c): ack-vs-append race — re-read immediately before
        // writing; if the key changed since our read (a concurrent
        // append landed), re-apply the filter to the FRESH list so
        // the appended report is not clobbered. One retry covers
        // the realistic window; a second interleaving is
        // vanishingly small and is bounded by the same re-read.
        var freshRaw = await kv.get(name);
        if (freshRaw && freshRaw !== raw) {
          try {
            var freshList = JSON.parse(freshRaw);
            if (Array.isArray(freshList)) {
              kept = [];
              for (var fj = 0; fj < freshList.length; fj++) {
                var fitem = freshList[fj];
                if (!fitem || typeof fitem !== "object") {
                  kept.push(fitem);
                  continue;
                }
                var fev = fitem.event || "activate";
                if (want[fitem.id] && (!eventFilter || fev === eventFilter)) {
                  if (!ackedIds[fitem.id]) {
                    acked++;
                    ackedIds[fitem.id] = true;
                    ackedItems.push(fitem);
                  }
                } else {
                  kept.push(fitem);
                }
              }
            }
          } catch (e) {
            // Fresh read unusable: fall through with the original
            // `kept` (the write below still removes the acked ids
            // we saw; the concurrent append is retried by its own
            // caller if it notices).
          }
        }
        // One write per affected day key only; the rewrite carries
        // the 35-day TTL (M-25).
        await kv.put(name, JSON.stringify(kept), { expirationTtl: ACT_TTL });
        for (var ai = 0; ai < ackedItems.length; ai++) {
          if (ackedItems[ai].event === "generate_request") {
            processedGen.push(ackedItems[ai]);
          }
        }
      }
    }
  }
  // N-M4: a generate_request acked here leaves a processed record
  // (35-day TTL) so a later delivery can still verify the request
  // existed even though the queue entry is gone. This is the
  // safety net for an ack-first panel; the hard rule remains
  // deliver-then-ack.
  for (var pi = 0; pi < processedGen.length; pi++) {
    try {
      await kv.put(
        generateProcessedKey(processedGen[pi].id),
        JSON.stringify({
          request_id: processedGen[pi].id,
          distributor: processedGen[pi].distributor,
          acked_at: new Date().toISOString(),
        }),
        { expirationTtl: ACT_TTL }
      );
    } catch (e) {}
  }
  return jsonAuth({ ok: true, acked: acked });
}

// --- Activation-request mailbox (§18) --------------------------------------
// The fixed API contract (panel v1.0.23 + player v1.2.33 implement
// against the same contract): the worker is the mailbox + status
// tracker only — no serial verification, no signing.
var ACTREQ_DEVICE_ID = /^TV-[A-Z0-9]{6}$/;
var ACTREQ_SERIAL_HASH = /^[0-9a-f]{64}$/; // lowercase hex only —
// the player's sha256 hex is lowercase; an uppercase hash is a
// different string and is refused rather than silently accepted.
var ACTREQ_MAC = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;
var ACTREQ_REF = /^YAM-\d{6}$/;
var ACTREQ_RESULTS = { valid: true, invalid: true, unknown: true };

function actreqRecordKey(id) {
  return "actreq:r:" + id;
}
function actreqDedupeKey(deviceId, serialHash) {
  return "actreq:d:" + deviceId + ":" + serialHash;
}

function newActivationRequestId() {
  try {
    if (typeof crypto !== "undefined" && crypto.randomUUID) {
      return crypto.randomUUID();
    }
  } catch (e) {}
  return newReportId();
}

// X-STATS-KEY header ONLY — the §18 contract deliberately does NOT
// accept ?key= or a body key here (unlike authorized(), which keeps
// ?key= for the older endpoints during migration). A panel sending
// the key any other way gets 401.
function headerAuthorized(request, env) {
  if (!env.STATS_KEY) return false;
  try {
    return request.headers.get("X-STATS-KEY") === env.STATS_KEY;
  } catch (e) {
    return false;
  }
}

function validateActivationRequest(body) {
  // A plaintext serial must never enter this flow — the hash
  // arrives ready. Refuse it outright instead of ignoring it.
  if (body.serial !== undefined) return "bad serial";
  if (
    typeof body.device_id !== "string" ||
    !ACTREQ_DEVICE_ID.test(body.device_id)
  ) {
    return "bad device_id";
  }
  if (
    typeof body.serial_hash !== "string" ||
    !ACTREQ_SERIAL_HASH.test(body.serial_hash)
  ) {
    return "bad serial_hash";
  }
  // A5-L4 (§19): mac is best-effort telemetry, never a reason to
  // drop the report — an unparseable mac is stored as "" (see
  // handleActivationRequest). No 400 here for mac at all.
  if (typeof body.result !== "string" || !ACTREQ_RESULTS[body.result]) {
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
  if (
    body.ref !== undefined &&
    (typeof body.ref !== "string" || !ACTREQ_REF.test(body.ref))
  ) {
    return "bad ref";
  }
  return null;
}

function actreqHourNow() {
  return new Date().toISOString().slice(0, 13); // YYYY-MM-DDTHH (UTC)
}

// A5-L2 (§19): the pending record a dedupe index points at, or
// null when the index is absent, stale, unparseable, or resolved.
// Used before the rate-limit check (a retry must never 429),
// immediately before storing (a concurrent identical request
// may have landed while this one was in the rate-limit read),
// and by the post-write sweep below. A KV read failure
// propagates (500, as before) except in the sweep, where the
// caller treats a failed re-read as "no winner seen".
async function dedupePendingRecord(kv, dedupeKey) {
  var id = await kv.get(dedupeKey);
  if (!id) return null;
  var raw = await kv.get(actreqRecordKey(id));
  if (!raw) return null;
  try {
    var rec = JSON.parse(raw);
    if (rec && rec.status === "pending") return rec;
  } catch (e) {}
  return null;
}

async function handleActivationRequest(request, env) {
  var parsed = await parseJsonBody(request, BODY_CAP_ACTREQ);
  if (!parsed.ok) {
    return json({ ok: false, error: parsed.error }, parsed.status);
  }
  var body = parsed.body;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return json({ ok: false, error: "bad json" }, 400);
  }
  var err = validateActivationRequest(body);
  if (err) return json({ ok: false, error: err }, 400);
  var kv = env.STATS_KV;
  // Dedupe FIRST, before the rate-limit check: a player retrying
  // a pending request must get its existing id back even when the
  // IP has already used its hourly budget — a repeat is free
  // (no write, no budget consumed) and must never 429.
  var dedupeKey = actreqDedupeKey(body.device_id, body.serial_hash);
  var existing = await dedupePendingRecord(kv, dedupeKey);
  if (existing) {
    return json({ ok: true, id: existing.id, status: "pending" });
  }
  // Stale index (record gone, or resolved without the index
  // delete landing) — fall through and store a fresh request.
  // Rate limit: NEW requests only, per IP per UTC hour.
  var ip = clientIp(request);
  var bucketHash = ip ? await ipBucketHash(env, ip) : "";
  var bucket = bucketHash ? "h:" + bucketHash : ip ? "ip:" + ip : "";
  var hour = actreqHourNow();
  var rlKey = bucket ? "rl:actreq:" + bucket + ":" + hour : null;
  var rlUsed = 0;
  if (rlKey) {
    rlUsed = parseInt((await kv.get(rlKey)) || "0", 10) || 0;
    if (rlUsed >= ACTREQ_IP_HOUR_CAP) {
      return json({ ok: false, error: "rate limited" }, 429);
    }
  }
  // A5-L2 (§19): check once more immediately before storing — a
  // concurrent identical request may have landed while this one
  // was in the rate-limit read. Same rule as the pre-check: a
  // pending record wins, a stale index falls through.
  var late = await dedupePendingRecord(kv, dedupeKey);
  if (late) {
    return json({ ok: true, id: late.id, status: "pending" });
  }
  var now = new Date().toISOString();
  var rec = {
    id: newActivationRequestId(),
    device_id: body.device_id,
    serial_hash: body.serial_hash,
    // A5-L4 (§19): store a real colon MAC or "", never garbage —
    // an unparseable mac lands as "" instead of 400ing the report.
    mac:
      typeof body.mac === "string" &&
      (body.mac === "" || ACTREQ_MAC.test(body.mac))
        ? body.mac
        : "",
    result: body.result,
    timestamp: body.timestamp,
    status: "pending",
    created_at: now,
  };
  if (typeof body.ref === "string") rec.ref = body.ref;
  await kv.put(actreqRecordKey(rec.id), JSON.stringify(rec), {
    expirationTtl: ACT_TTL,
  });
  await kv.put(dedupeKey, rec.id, { expirationTtl: ACT_TTL });
  // A5-L2 (§19): post-write dedupe sweep. Two concurrent identical
  // requests can both pass the checks above and both store; the
  // loser must not leave an orphan pending record behind.
  // Re-read the index we just wrote: if it now points at a
  // different pending record, that request won — delete our
  // just-stored record and return the winner's id. The loser
  // consumes NO rate-limit budget (the counter put below runs
  // only for the winner). If the index is gone or points at a
  // stale record, re-point it at our live record. Residual: KV
  // has no compare-and-swap, so a duplicate can still land if
  // the winner's index put falls in the gap between the loser's
  // last check and its re-read (one KV round trip) — the panel
  // should resolve duplicates by (device_id, serial_hash) if
  // it ever sees two pending rows for one device.
  var winner = null;
  try {
    winner = await dedupePendingRecord(kv, dedupeKey);
  } catch (e) {}
  if (winner && winner.id !== rec.id) {
    try {
      await kv.delete(actreqRecordKey(rec.id));
    } catch (e) {}
    return json({ ok: true, id: winner.id, status: "pending" });
  }
  if (!winner) {
    try {
      await kv.put(dedupeKey, rec.id, { expirationTtl: ACT_TTL });
    } catch (e) {}
  }
  if (rlKey) {
    await kv.put(rlKey, String(rlUsed + 1), { expirationTtl: 7200 });
  }
  return json({ ok: true, id: rec.id, status: "pending" });
}

async function handleActivationRequestsList(request, env) {
  if (!headerAuthorized(request, env)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  var url = new URL(request.url);
  var status = url.searchParams.get("status") || "pending";
  if (
    status !== "pending" &&
    status !== "approved" &&
    status !== "rejected" &&
    status !== "all"
  ) {
    return jsonAuth({ ok: false, error: "bad status" }, 400);
  }
  // A5-L1 (§19): cursor + limit pagination, same convention as
  // GET /activations (N-L10) — limit default 100, max 500; the
  // cursor is an opaque (created_at, id) pair; a call with no
  // cursor/limit returns the first page, newest first.
  var limitRaw = parseInt(url.searchParams.get("limit") || "", 10);
  var limit = isNaN(limitRaw) || limitRaw < 1 ? 100 : Math.min(limitRaw, 500);
  var cursorRaw = url.searchParams.get("cursor") || "";
  var cursor = decodeActCursor(cursorRaw);
  if (cursor && cursor.bad) {
    return jsonAuth({ ok: false, error: "bad cursor" }, 400);
  }
  var kv = env.STATS_KV;
  // A6-L1 (§19): light per-IP cap on the authed GET — the
  // key-check button fires this endpoint on every tap and it
  // had no throttle at all. Auth failures and bad params above
  // consume nothing; the cap counts authed calls only and is
  // skipped when no IP is observed, like the POST cap. The
  // counter write is best-effort: a failed counter write must
  // never fail the read itself.
  var ip = clientIp(request);
  var bucketHash = ip ? await ipBucketHash(env, ip) : "";
  var bucket = bucketHash ? "h:" + bucketHash : ip ? "ip:" + ip : "";
  if (bucket) {
    var minute = new Date().toISOString().slice(0, 16); // YYYY-MM-DDTHH:MM (UTC)
    var listRlKey = "rl:actreq-list:" + bucket + ":" + minute;
    var listUsed = parseInt((await kv.get(listRlKey)) || "0", 10) || 0;
    if (listUsed >= ACTREQ_LIST_IP_MIN_CAP) {
      return jsonAuth({ ok: false, error: "rate limited" }, 429);
    }
    try {
      await kv.put(listRlKey, String(listUsed + 1), {
        expirationTtl: ACTREQ_LIST_IP_TTL,
      });
    } catch (e) {}
  }
  // The mailbox keys end in random UUIDs, so KV list order
  // carries no time order — a correct newest-first page needs
  // the whole mailbox scanned (one list per 1,000 keys + one
  // read per stored record). The old code did the same scan
  // but kept only an arbitrary 1,000-record subset and returned
  // it all in one unbounded response; the scan now walks every
  // KV page and the response is bounded to `limit` with a
  // cursor, so no pending request is invisible past 1,000
  // records and no call returns an unbounded body.
  var all = [];
  var listCursor = undefined;
  for (;;) {
    var page = await kv.list({
      prefix: "actreq:r:",
      limit: 1000,
      cursor: listCursor,
    });
    var keys = (page && page.keys) || [];
    for (var i = 0; i < keys.length; i++) {
      var raw = await kv.get(keys[i].name);
      if (!raw) continue;
      var rec;
      try {
        rec = JSON.parse(raw);
      } catch (e) {
        continue;
      }
      if (!rec || typeof rec !== "object" || !rec.id) continue;
      if (status !== "all" && rec.status !== status) continue;
      all.push(rec);
    }
    if (!page || page.list_complete || !page.cursor) break;
    listCursor = page.cursor;
  }
  all.sort(function (a, b) {
    if (a.created_at < b.created_at) return 1;
    if (a.created_at > b.created_at) return -1;
    if (a.id < b.id) return 1;
    if (a.id > b.id) return -1;
    return 0;
  });
  // The next page starts strictly after the cursor entry in the
  // newest-first order (created_at desc, id desc) — so a record
  // created between pages sorts before the cursor and is never
  // returned twice or skipped.
  var start = 0;
  if (cursor) {
    while (start < all.length) {
      var entry = all[start];
      if (
        entry.created_at < cursor.r ||
        (entry.created_at === cursor.r && entry.id < cursor.i)
      ) {
        break;
      }
      start++;
    }
  }
  var out = all.slice(start, start + limit);
  var nextCursor = null;
  if (start + limit < all.length && out.length > 0) {
    var last = out[out.length - 1];
    nextCursor = encodeActCursor(last.created_at, last.id);
  }
  return jsonAuth({ ok: true, requests: out, next_cursor: nextCursor });
}

async function handleActivationRequestResolve(request, env, id) {
  if (!headerAuthorized(request, env)) {
    return jsonAuth({ ok: false, error: "unauthorized" }, 401);
  }
  var parsed = await parseJsonBody(request, BODY_CAP_ACTREQ);
  if (!parsed.ok) {
    return jsonAuth({ ok: false, error: parsed.error }, parsed.status);
  }
  var body = parsed.body;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return jsonAuth({ ok: false, error: "bad json" }, 400);
  }
  if (body.status !== "approved" && body.status !== "rejected") {
    return jsonAuth({ ok: false, error: "bad status" }, 400);
  }
  if (body.reason !== undefined && typeof body.reason !== "string") {
    return jsonAuth({ ok: false, error: "bad reason" }, 400);
  }
  var kv = env.STATS_KV;
  var raw = await kv.get(actreqRecordKey(id));
  if (!raw) {
    return jsonAuth({ ok: false, error: "not found" }, 404);
  }
  var rec;
  try {
    rec = JSON.parse(raw);
  } catch (e) {
    return jsonAuth({ ok: false, error: "not found" }, 404);
  }
  if (!rec || typeof rec !== "object") {
    return jsonAuth({ ok: false, error: "not found" }, 404);
  }
  // Idempotent: a re-resolve returns the stored resolution
  // unchanged instead of flipping the outcome.
  if (rec.status === "approved" || rec.status === "rejected") {
    return jsonAuth({ ok: true, id: rec.id, status: rec.status });
  }
  rec.status = body.status;
  rec.resolved_at = new Date().toISOString();
  if (typeof body.reason === "string" && body.reason) {
    rec.reason = body.reason.slice(0, ACTREQ_REASON_MAX);
  }
  await kv.put(actreqRecordKey(rec.id), JSON.stringify(rec), {
    expirationTtl: ACT_TTL,
  });
  try {
    await kv.delete(actreqDedupeKey(rec.device_id, rec.serial_hash));
  } catch (e) {}
  return jsonAuth({ ok: true, id: rec.id, status: rec.status });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
        // N-L4: preflight allow-headers must include X-STATS-KEY
        // (the panel sends it on authed calls).
        "access-control-allow-headers": "content-type, x-stats-key",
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
      if (url.pathname === "/version" && request.method === "GET") {
        return await handleVersion(request, env);
      }
      if (url.pathname === "/sync" && request.method === "POST") {
        return await handleSyncPush(request, env);
      }
      if (url.pathname === "/sync" && request.method === "GET") {
        return await handleSyncVector(request, env);
      }
      if (url.pathname.startsWith("/sync/") && request.method === "GET") {
        var syncName = safeDecode(url.pathname.slice("/sync/".length));
        if (!syncName.ok) {
          return json({ ok: false, error: "bad name" }, 400);
        }
        return await handleSyncFile(request, env, syncName.value);
      }
      if (
        url.pathname.startsWith("/sync/") &&
        request.method === "DELETE"
      ) {
        var delName = safeDecode(url.pathname.slice("/sync/".length));
        if (!delName.ok) {
          return jsonAuth({ ok: false, error: "bad name" }, 400);
        }
        return await handleSyncDelete(request, env, delName.value);
      }
      if (url.pathname === "/activations/ack" && request.method === "POST") {
        return await handleActivationsAck(request, env);
      }
      if (url.pathname === "/activations/request" && request.method === "POST") {
        return await handleActivationRequest(request, env);
      }
      if (url.pathname === "/activations/requests" && request.method === "GET") {
        return await handleActivationRequestsList(request, env);
      }
      if (
        url.pathname.startsWith("/activations/requests/") &&
        request.method === "POST" &&
        url.pathname.endsWith("/resolve")
      ) {
        var resolveId = safeDecode(
          url.pathname.slice(
            "/activations/requests/".length,
            -"/resolve".length
          )
        );
        if (!resolveId.ok || !resolveId.value) {
          return jsonAuth({ ok: false, error: "not found" }, 404);
        }
        return await handleActivationRequestResolve(
          request,
          env,
          resolveId.value
        );
      }
      if (url.pathname === "/generate" && request.method === "POST") {
        return await handleGenerateDelivery(request, env);
      }
      if (
        url.pathname.startsWith("/generate/") &&
        request.method === "POST" &&
        url.pathname.endsWith("/ack")
      ) {
        var ackId = safeDecode(
          url.pathname.slice("/generate/".length, -"/ack".length)
        );
        if (!ackId.ok) {
          return jsonAuth({ ok: false, error: "not found" }, 404);
        }
        return await handleGenerateAck(request, env, ackId.value);
      }
      if (
        url.pathname.startsWith("/generate/") &&
        request.method === "GET"
      ) {
        // A4-L11 (§17): GET on /generate/<id>/ack is a wrong verb
        // on a known path — 405, not the 404 the generic read
        // branch used to return for the phantom id "<id>/ack".
        if (url.pathname.endsWith("/ack")) {
          return json({ ok: false, error: "method not allowed" }, 405);
        }
        var readId = safeDecode(url.pathname.slice("/generate/".length));
        if (!readId.ok) {
          return json({ ok: false, error: "not found" }, 404);
        }
        return await handleGenerateRead(request, env, readId.value);
      }
      if (url.pathname === "/parental" && request.method === "POST") {
        return await handleParentalSave(request, env);
      }
      if (url.pathname === "/parental" && request.method === "GET") {
        return await handleParentalRead(request, env);
      }
      // N-L4: a wrong method on a KNOWN path is 405, not 404 —
      // the client has the right URL and the wrong verb.
      if (isKnownPath(url.pathname)) {
        return json({ ok: false, error: "method not allowed" }, 405);
      }
      return json({ ok: false, error: "not found" }, 404);
    } catch (e) {
      // N-L3: 500s never carry CORS (jsonAuth omits the wildcard).
      return jsonAuth({ ok: false, error: "server error" }, 500);
    }
  },
};

// N-L4: paths the worker knows (any method). A request to one of
// these with an unsupported method gets 405; anything else is 404.
function isKnownPath(pathname) {
  if (
    pathname === "/ping" ||
    pathname === "/stats" ||
    pathname === "/activations" ||
    pathname === "/activations/request" ||
    pathname === "/activations/requests" ||
    pathname === "/heartbeats" ||
    pathname === "/sync" ||
    pathname === "/version" ||
    pathname === "/activations/ack" ||
    pathname === "/generate" ||
    pathname === "/parental"
  ) {
    return true;
  }
  if (pathname.startsWith("/sync/") || pathname.startsWith("/generate/") || pathname.startsWith("/activations/requests/")) {
    return true;
  }
  return false;
}
