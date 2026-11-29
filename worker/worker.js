// yamen-stats — Cloudflare Worker counter for YZ Player (free tier).
//
// Bindings (dashboard): KV namespace bound as STATS_KV.
// Env var (dashboard, encrypted): STATS_KEY — secret for /stats.
//
//   POST /ping  {app, v, platform, event: "install"|"open", id}
//     - country comes from request.cf.country (Cloudflare, from the
//       request IP — no GPS, no personal data, no serial, no name).
//     - an install is counted once per id; an open once per id per day.
//     - keys: day:<YYYY-MM-DD>:<event>:<CC> and tot:<event>:<CC>.
//   GET /stats?key=STATS_KEY
//     - {totals, by_country, by_day} for the admin panel.
//
// Limits (free tier): 100k Worker requests/day, 100k KV reads/day,
// 1k KV writes/day. One ping = 1 read + up to 3 writes, so the free
// tier covers roughly 300 devices pinging daily. Past that, move the
// counters to D1 (100k writes/day free) or a paid KV plan.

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

async function bump(kv, key) {
  var cur = parseInt((await kv.get(key)) || "0", 10) || 0;
  await kv.put(key, String(cur + 1));
}

async function handlePing(request, env) {
  var body;
  try {
    body = await request.json();
  } catch (e) {
    return json({ ok: false, error: "bad json" }, 400);
  }
  var event = body && body.event;
  var id = body && body.id;
  if (event !== "install" && event !== "open") {
    return json({ ok: false, error: "bad event" }, 400);
  }
  if (typeof id !== "string" || !id || id.length > 64) {
    return json({ ok: false, error: "bad id" }, 400);
  }
  var cc = (request.cf && request.cf.country) || "XX";
  cc = String(cc).toUpperCase().slice(0, 2);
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

async function handleStats(request, env) {
  var url = new URL(request.url);
  var key = url.searchParams.get("key") || "";
  if (!env.STATS_KEY || key !== env.STATS_KEY) {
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
      return json({ ok: false, error: "not found" }, 404);
    } catch (e) {
      return json({ ok: false, error: "server error" }, 500);
    }
  },
};
