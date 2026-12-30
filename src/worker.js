// Greenlit backend — Cloudflare Worker + D1.
// Garmin OAuth2 (PKCE) sign-in, Garmin push receiver, per-user app state, fault log, and a small "tool" API
// that returns data in the same shape the Greenlit app already understands.

import { vapid, sendPush } from "./push.js";
import { sendEmail, welcomeEmail, checkUnsub } from "./email.js";

const GARMIN_AUTH = "https://connect.garmin.com/oauth2Confirm";
const GARMIN_TOKEN = "https://connectapi.garmin.com/di-oauth2-service/oauth/token"; // per Garmin OAuth2 PKCE spec
const GARMIN_API = "https://apis.garmin.com";
const SESSION_DAYS = 90;
const APP_VERSION = "web-3";
const ctxRef = { ctx: null, origin: "" };

/* ------------------------------------------------------------------ helpers */
const now = () => Date.now();
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extra } });
const err = (status, code, message) => json({ error: { code, message } }, status);
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const randomToken = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s) => b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const ymd = (ms) => new Date(ms).toISOString().slice(0, 10);
const addDays = (day, n) => ymd(Date.parse(day + "T12:00:00Z") + n * 864e5);
const mean = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : null);

// AES-GCM for Garmin tokens at rest. TOKEN_KEY = any long random string (set as a secret).
async function aesKey(env) {
  const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.TOKEN_KEY || ""));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function enc(env, text) {
  if (!text) return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(env), new TextEncoder().encode(text));
  return b64url(iv) + "." + b64url(ct);
}
async function dec(env, blob) {
  if (!blob) return null;
  const [ivs, cts] = blob.split(".");
  const un = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: un(ivs) }, await aesKey(env), un(cts));
  return new TextDecoder().decode(pt);
}

/* ------------------------------------------------------------------ sessions */
async function userFromRequest(req, env) {
  const h = req.headers.get("authorization") || "";
  const tok = h.startsWith("Bearer ") ? h.slice(7).trim() : null;
  if (!tok) return null;
  const row = await env.DB.prepare("SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?")
    .bind(await sha256(tok), now()).first();
  if (row) await env.DB.prepare("UPDATE users SET last_seen = ? WHERE id = ?").bind(now(), row.id).run();
  return row || null;
}

/* ------------------------------------------------------------------ Garmin OAuth */
function redirectUri(req) {
  const u = new URL(req.url);
  return `${u.origin}/auth/garmin/callback`;
}
async function authStart(req, env) {
  if (!env.GARMIN_CLIENT_ID || env.GARMIN_CLIENT_ID === "SET_ME") return err(500, "not_configured", "Garmin client ID is not set yet.");
  const verifier = randomToken(48);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const state = randomToken(24), link = (new URL(req.url).searchParams.get("link") || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || null;
  await env.DB.prepare("INSERT INTO oauth_state (state, verifier, created_at, link) VALUES (?, ?, ?, ?)").bind(state, verifier, now(), link).run();
  const p = new URLSearchParams({ response_type: "code", client_id: env.GARMIN_CLIENT_ID, code_challenge: challenge, code_challenge_method: "S256", redirect_uri: redirectUri(req), state });
  return Response.redirect(`${GARMIN_AUTH}?${p}`, 302);
}
async function tokenRequest(env, params) {
  const r = await fetch(GARMIN_TOKEN, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(params) });
  const text = await r.text();
  if (!r.ok) throw Object.assign(new Error(`Garmin token error ${r.status}: ${text.slice(0, 200)}`), { code: "garmin_token" });
  return JSON.parse(text);
}
async function authCallback(req, env) {
  const u = new URL(req.url);
  const back = (msg) => Response.redirect(`${u.origin}/#auth_error=${encodeURIComponent(msg)}`, 302);
  if (u.searchParams.get("error")) return back("You cancelled the Garmin connection.");
  const code = u.searchParams.get("code"), state = u.searchParams.get("state");
  if (!code || !state) return back("Garmin didn't send a code. Try again.");
  const st = await env.DB.prepare("SELECT verifier, created_at, link FROM oauth_state WHERE state = ?").bind(state).first();
  await env.DB.prepare("DELETE FROM oauth_state WHERE state = ?").bind(state).run();
  if (!st || now() - st.created_at > 15 * 60e3) return back("That sign-in link expired. Try again.");
  try {
    const t = await tokenRequest(env, { grant_type: "authorization_code", client_id: env.GARMIN_CLIENT_ID, client_secret: env.GARMIN_CLIENT_SECRET, code, code_verifier: st.verifier, redirect_uri: redirectUri(req) });
    const idr = await fetch(`${GARMIN_API}/wellness-api/rest/user/id`, { headers: { authorization: `Bearer ${t.access_token}` } });
    if (!idr.ok) throw Object.assign(new Error(`Garmin user id error ${idr.status}`), { code: "garmin_user_id" });
    const gid = String((await idr.json()).userId);
    let user = await env.DB.prepare("SELECT id FROM users WHERE garmin_user_id = ?").bind(gid).first();
    const uid = user ? user.id : crypto.randomUUID();
    const exp = now() + (t.expires_in || 86400) * 1000, rexp = t.refresh_token_expires_in ? now() + t.refresh_token_expires_in * 1000 : null;
    if (user) await env.DB.prepare("UPDATE users SET access_enc=?, refresh_enc=?, token_expires=?, refresh_expires=?, last_seen=? WHERE id=?")
      .bind(await enc(env, t.access_token), await enc(env, t.refresh_token), exp, rexp, now(), uid).run();
    else await env.DB.prepare("INSERT INTO users (id, garmin_user_id, access_enc, refresh_enc, token_expires, refresh_expires, created_at, last_seen) VALUES (?,?,?,?,?,?,?,?)")
      .bind(uid, gid, await enc(env, t.access_token), await enc(env, t.refresh_token), exp, rexp, now(), now()).run();
    const session = randomToken(32);
    await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?,?,?,?)").bind(await sha256(session), uid, now(), now() + SESSION_DAYS * 864e5).run();
    // Home-screen apps on iPhone keep separate storage from the browser that finished the Garmin sign-in.
    // The app left a one-time "link" id; it claims this session with it when it comes back to the front.
    if (st.link) await env.DB.prepare("INSERT OR REPLACE INTO link_sessions (link, session, created_at) VALUES (?,?,?)").bind(st.link, session, now()).run();
    // History: Garmin only allows backfill if the user switched on "Historical Data" when connecting (permission
    // HISTORICAL_DATA_EXPORT). Garmin tells us the permissions in a userPermissionsChange push right after this,
    // and that push starts the backfill (see garminPush).
    return Response.redirect(`${u.origin}/#session=${session}${user ? "" : "&new=1"}`, 302);
  } catch (e) {
    await logFault(env, null, "server", e.code || "oauth", String(e.message || e));
    return back("Couldn't finish connecting Garmin. Try again in a minute.");
  }
}
async function garminAccess(env, user) {
  if (user.token_expires && user.token_expires - 120e3 > now()) return dec(env, user.access_enc);
  const refresh = await dec(env, user.refresh_enc);
  if (!refresh) return null;
  const t = await tokenRequest(env, { grant_type: "refresh_token", client_id: env.GARMIN_CLIENT_ID, client_secret: env.GARMIN_CLIENT_SECRET, refresh_token: refresh });
  await env.DB.prepare("UPDATE users SET access_enc=?, refresh_enc=?, token_expires=? WHERE id=?")
    .bind(await enc(env, t.access_token), await enc(env, t.refresh_token || refresh), now() + (t.expires_in || 86400) * 1000, user.id).run();
  return t.access_token;
}

/* ------------------------------------------------------------------ Garmin backfill */
// Asks Garmin to re-send past summaries to our push endpoint (asynchronous; data arrives over minutes).
// Each request covers at most 90 days. Results are logged so the owner can see whether the tier allows it.
// What Greenlit needs for a baseline, newest window first. Garmin allows 30 days per request and rate-limits apps,
// so requests are spaced out.
const BACKFILL = ["sleeps", "hrv", "dailies", "activities", "respiration", "pulseOx", "activityDetails"];
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
async function backfill(env, user, days = 60) {
  const tok = await garminAccess(env, user);
  if (!tok) return { ok: false, error: "no token" };
  const end = Math.floor(now() / 1000), out = {};
  for (const type of BACKFILL) {
    let stop = end, codes = [];
    while (stop > end - days * 86400) {
      const start = Math.max(end - days * 86400, stop - 30 * 86400);
      try {
        const r = await fetch(`${GARMIN_API}/wellness-api/rest/backfill/${type}?summaryStartTimeInSeconds=${start}&summaryEndTimeInSeconds=${stop}`, { headers: { authorization: `Bearer ${tok}` } });
        codes.push(r.status);
        if (r.status >= 400 && r.status !== 409) await logFault(env, user.id, "backfill", `backfill_${r.status}`, `${type}: ${(await r.text()).slice(0, 200)}`);
        if (r.status === 403 || r.status === 412) { out[type] = String(r.status); await recordBackfill(env, user, days, { denied: r.status }); return { ok: false, denied: true }; }
      } catch (e) { codes.push("err"); }
      stop = start; await pause(1200);
    }
    out[type] = codes.join(",");
  }
  await recordBackfill(env, user, days, out);
  return { ok: true, result: out };
}
async function recordBackfill(env, user, days, result) {
  await env.DB.prepare("INSERT INTO app_state (user_id, key, json, updated_at) VALUES (?,?,?,?) ON CONFLICT(user_id, key) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at")
    .bind(user.id, "_backfill", JSON.stringify({ at: now(), days, result }), now()).run();
}
// Called when Garmin reports the user's permissions. Backfills once per connection when history is allowed.
async function maybeBackfill(env, uid, perms) {
  await env.DB.prepare("UPDATE users SET perms = ? WHERE id = ?").bind(JSON.stringify(perms || []), uid).run();
  if (!(perms || []).includes("HISTORICAL_DATA_EXPORT")) return;
  const last = await env.DB.prepare("SELECT json FROM app_state WHERE user_id = ? AND key = '_backfill'").bind(uid).first();
  const prev = last ? JSON.parse(last.json) : null;
  if (prev && prev.result && !prev.result.denied && now() - prev.at < 6 * 3600e3) return; // already done for this connection
  const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(uid).first();
  if (user) await backfill(env, user, 60).catch((e) => logFault(env, uid, "backfill", "backfill_error", String(e.message || e)));
}

/* ------------------------------------------------------------------ Garmin push */
// Garmin posts {"sleeps":[...], "dailies":[...], "hrv":[...], "activities":[...], "activityDetails":[...], ...}
// Each item carries the Garmin userId. We keep items for users we know and ignore the rest.
function itemDay(it) {
  if (it.calendarDate) return it.calendarDate;
  const s = it.startTimeInSeconds ?? it.summary?.startTimeInSeconds;
  const off = it.startTimeOffsetInSeconds ?? it.summary?.startTimeOffsetInSeconds ?? 0;
  return s != null ? ymd((s + off) * 1000) : null;
}
function itemId(kind, it) {
  return String(it.summaryId ?? it.activityId ?? `${kind}-${it.calendarDate ?? it.startTimeInSeconds ?? randomToken(6)}`);
}
// Best average power over standard durations, from second-by-second samples.
function powerBests(samples) {
  const w = [];
  for (const s of samples || []) if (s.powerInWatts != null && s.startTimeInSeconds != null) w.push([s.startTimeInSeconds, +s.powerInWatts]);
  if (w.length < 30) return null;
  w.sort((a, b) => a[0] - b[0]);
  const t0 = w[0][0], n = w[w.length - 1][0] - t0 + 1, sec = new Float64Array(n);
  for (const [t, p] of w) sec[t - t0] = p;           // gaps count as 0 W (coasting)
  const best = (d) => { if (n < d) return null; let s = 0, m = 0; for (let i = 0; i < n; i++) { s += sec[i]; if (i >= d) s -= sec[i - d]; if (i >= d - 1 && s > m) m = s; } return Math.round(m / d); };
  // Normalized power: 30 s rolling average, ^4, mean, ^0.25
  let np = null; if (n >= 60) { let s = 0, acc = 0, c = 0; for (let i = 0; i < n; i++) { s += sec[i]; if (i >= 30) s -= sec[i - 30]; if (i >= 29) { acc += (s / 30) ** 4; c++; } } np = Math.round((acc / c) ** 0.25); }
  const avg = Math.round(sec.reduce((a, b) => a + b, 0) / n);
  return { "5s": best(5), "1min": best(60), "5min": best(300), "20min": best(1200), "60min": best(3600), np, avg };
}
async function garminPush(req, env, key) {
  if (!env.PUSH_KEY || key !== env.PUSH_KEY) return err(404, "not_found", "Not found");
  let body; try { body = await req.json(); } catch { return err(400, "bad_json", "Bad JSON"); }
  const map = new Map(); // garmin user id -> our id
  const ourId = async (gid) => {
    gid = String(gid); if (map.has(gid)) return map.get(gid);
    const r = await env.DB.prepare("SELECT id FROM users WHERE garmin_user_id = ?").bind(gid).first();
    map.set(gid, r ? r.id : null); return r ? r.id : null;
  };
  const stmts = [];let unknown = 0;const slept = new Map(); // our user id -> sleep day that just arrived
  for (const [kind, items] of Object.entries(body || {})) {
    if (!Array.isArray(items)) continue;
    for (const it of items) {
      const uid = it && it.userId != null ? await ourId(it.userId) : null;
      if (!uid) { if (kind !== "deregistrations") unknown++; continue; }
      if (kind === "deregistrations") { stmts.push(...deleteUserStmts(env, uid)); continue; }
      if (kind === "userPermissionsChange" && ctxRef.ctx) ctxRef.ctx.waitUntil(maybeBackfill(env, uid, it.permissions));
      let stored = it;
      if (kind === "activityDetails") {
        // Keep the summary and the computed power numbers, not thousands of raw samples.
        const pb = powerBests(it.samples);
        const hr = (it.samples || []).map((s) => s.heartRate).filter((v) => v > 0);
        stored = { summary: it.summary || {}, activityId: it.activityId, power: pb, maxHr: hr.length ? Math.max(...hr) : null };
      }
      const dev = it.deviceName || it.summary?.deviceName;
      if (kind === "sleeps" && it.calendarDate && (it.durationInSeconds || 0) >= 3 * 3600) slept.set(uid, it.calendarDate);
      if (dev) stmts.push(env.DB.prepare("UPDATE users SET device = ? WHERE id = ?").bind(String(dev).slice(0, 60), uid));
      // Real Garmin data replaces anything imported by hand for the same day (avoids counting a night or ride twice).
      if (["sleeps", "hrv", "dailies", "activities"].includes(kind) && itemDay(it)) stmts.push(env.DB.prepare("DELETE FROM garmin_data WHERE user_id = ? AND kind = ? AND day = ? AND json_extract(json, '$.imported') = 1").bind(uid, kind, itemDay(it)));
      stmts.push(env.DB.prepare("INSERT INTO garmin_data (user_id, kind, item_id, day, json, received_at) VALUES (?,?,?,?,?,?) ON CONFLICT(user_id, kind, item_id) DO UPDATE SET day=excluded.day, json=excluded.json, received_at=excluded.received_at")
        .bind(uid, kind, itemId(kind, it.summary ? { ...it.summary, activityId: it.activityId } : it), itemDay(it), JSON.stringify(stored), now()));
    }
  }
  for (let i = 0; i < stmts.length; i += 50) await env.DB.batch(stmts.slice(i, i + 50));
  if (slept.size && ctxRef.ctx) ctxRef.ctx.waitUntil(morningPings(env, slept));
  if (unknown) await logFault(env, null, "garmin_push", "unknown_user", `${unknown} item(s) for Garmin users not in Greenlit (kinds: ${Object.keys(body || {}).join(", ")})`);
  return json({ ok: true, stored: stmts.length });
}

/* ------------------------------------------------------------------ morning notification */
// When last night's sleep arrives (the watch synced after waking), ping each of the user's devices once per day.
async function pingUser(env, uid, msg, day) {
  const subs = (await env.DB.prepare("SELECT * FROM push_subs WHERE user_id = ?").bind(uid).all()).results || [];
  let sent = 0; const errors = [];
  for (const s of subs) {
    if (day && s.last_day === day) continue;
    const r = await sendPush(env, s, msg, ctxRef.origin).catch((e) => String(e.message || e));
    if (r === "ok") { sent++; if (day) await env.DB.prepare("UPDATE push_subs SET last_day = ? WHERE endpoint = ?").bind(day, s.endpoint).run(); }
    else if (r === "gone") await env.DB.prepare("DELETE FROM push_subs WHERE endpoint = ?").bind(s.endpoint).run();
    else { errors.push(r); await logFault(env, uid, "push", "push_failed", r); }
  }
  return { devices: subs.length, sent, errors };
}
const OWNER_ID = "ea1af902-ddd3-4d19-96ff-ca7d36f0ae71"; // Boaz
// Push a warning straight to the owner's phone(s).
async function pingOwner(env, title, body) {
  const o = (env.OWNER_GARMIN_ID ? await env.DB.prepare("SELECT id FROM users WHERE garmin_user_id = ?").bind(env.OWNER_GARMIN_ID).first() : null) || { id: OWNER_ID };
  return o ? pingUser(env, o.id, { title, body, url: "/#today" }) : { devices: 0, sent: 0, errors: ["no owner"] };
}
async function morningPings(env, slept) {
  for (const [uid, day] of slept) {
    if (day < addDays(ymd(now()), -1)) continue; // an old night re-sent by Garmin: no ping
    await pingUser(env, uid, { title: "Your Greenlit score is ready", body: "Open it and do the 10-second morning check to make today's call more accurate.", url: "/#today" }, day);
  }
}

/* ------------------------------------------------------------------ AI coach (Claude when ANTHROPIC_API_KEY is set; Workers AI fallback) */
const COACH_FALLBACK = "@cf/meta/llama-3.3-70b-instruct-fp8-fast", COACH_PER_DAY = 25;
const COACH_SPEC = `You are the coach inside Greenlit, a training-readiness app for cyclists and runners that reads Garmin data. You talk to the athlete directly, like an experienced endurance coach and sports scientist who knows this app inside out.

HOW GREENLIT WORKS (use these definitions exactly; never confuse them with Garmin's own scores):
- Readiness (0-100), set once each morning and fixed for the day: (0.85-w)*Recovery + w*MorningCheck + 0.15*Load. w is 0.40 in the first week and eases to 0.20 by 28 nights. Without a morning check: 0.80*Recovery + 0.20*Load.
- Colour bands from Readiness: 67+ green "Go hard"; 34-66 "Steady Z2 day"; under 34 "Easy spin/run or day off". A hard stop (listed in hardStops) overrides the colour and caps the day at easy. Never tell the athlete to train hard when there is a hard stop.
- Recovery (1-99%): from overnight HRV vs the athlete's own 28-night baseline (today and the 7-day average, about 55%), resting HR vs baseline (about 20%, higher is worse), breathing rate (5%), sleep score (15%) and bedtime regularity (5%). Body signals count less while the baseline is short (calibrating).
- hrvZ / hrv7dZ: how many standard deviations today's / the 7-day HRV is from the athlete's normal. About -0.5 to +0.5 is normal; -1 or lower is clearly low.
- Effort (0-100): today's training load from heart rate (Banister TRIMP), shown as 100*(1-e^(-TRIMP/160)). It is NOT Garmin's training load or Training Effect. Each colour has an effort target range (strainTarget). Effort past the top of the target = "Done for today".
- Sleep score (%): 55% amount vs need, 15% efficiency, 15% deep+REM share, 15% bedtime timing vs the 7-night median. Sleep need = base + extra after hard days + paying back debt. Naps count toward sleep but with diminishing credit.
- Load: acute (7-day) vs chronic (28-day) training balance. Ratio about 0.8-1.3 is the sweet spot; above 1.5 is a spike.
- Morning check: 4 questions 1-5 (freshness, muscles, stress/calm, motivation) plus illness. After 7 check-ins it is also compared with the athlete's usual answers.
- lastNightTags: optional things the athlete logged (alcohol with drinks, late meal, caffeine, late training, travel, heat, stress, sick). They explain the numbers; they never change the score.
- Planned sessions come from the athlete entering them by hand in Greenlit (Garmin does not share its calendar).

HOW TO ANSWER:
1. Answer the actual question first, in the first sentence.
2. Ground every claim in the ATHLETE DATA. Quote the real numbers with units (ms, bpm, h, W, %). Never invent a number, session, date or trend that is not in the data. If the data is missing or doesn't answer it, say so plainly and say what would.
3. Reason before you answer: check the numbers against the definitions above (e.g. a low hrvZ with a high resting HR means poor recovery even if the athlete feels fine). Don't contradict Greenlit's call; explain it. If you think the call is too cautious, say what would change it.
4. Be concrete about training: zones, durations, power (from FTP) or HR (from max HR), and what to do instead if today's plan doesn't fit. Use standard zones: Z1 under 55% FTP, Z2 56-75%, tempo 76-90%, threshold 91-105%, VO2 106-120%.
5. Be brief: 2-6 short sentences or a few short lines. Plain text, no markdown, no headings, no bullet symbols other than "-".
6. Medical red flags (chest pain, fainting, fever, injury, unusual breathlessness): tell them to stop and see a doctor. You are not a doctor.
7. Reply in the language the athlete writes in.`;
async function coach(req, env, user) {
  if (!env.ANTHROPIC_API_KEY && !env.AI) return err(503, "coach_off", "The coach isn't switched on yet.");
  const day = ymd(now()), key = "coach-usage";
  const u = await env.DB.prepare("SELECT json FROM app_state WHERE user_id = ? AND key = ?").bind(user.id, key).first();
  const used = u ? JSON.parse(u.json) : {}; const n = used.day === day ? used.n : 0;
  if (n >= COACH_PER_DAY) return err(429, "rate_limited", `That's ${COACH_PER_DAY} questions today. The coach is back tomorrow.`);
  const b = await req.json().catch(() => ({}));
  const msgs = (Array.isArray(b.messages) ? b.messages : []).filter((m) => m && ["user", "assistant"].includes(m.role)).map((m) => ({ role: m.role, content: String(m.content || "").slice(0, 30000) })).slice(-12);
  if (!msgs.length) return err(400, "bad_request", "No question.");
  while (msgs.reduce((x, m) => x + m.content.length, 0) > 60000 && msgs.length > 2) msgs.splice(1, 2);
  await env.DB.prepare("INSERT INTO app_state (user_id, key, json, updated_at) VALUES (?,?,?,?) ON CONFLICT(user_id, key) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at").bind(user.id, key, JSON.stringify({ day, n: n + 1 }), now()).run();
  let text = "";
  if (env.ANTHROPIC_API_KEY) {
    try {
      const r = await fetch("https://api.anthropic.com/v1/messages", { method: "POST", headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
        body: JSON.stringify({ model: env.COACH_MODEL || "claude-sonnet-5-5", max_tokens: 2500, system: [{ type: "text", text: COACH_SPEC, cache_control: { type: "ephemeral" } }], messages: msgs }) });
      const j = await r.json().catch(() => ({}));
      if (r.ok) text = (j.content || []).filter((c) => c.type === "text").map((c) => c.text).join("").trim();
      else await logFault(env, user.id, "coach", `claude_${r.status}`, String(j?.error?.message || "").slice(0, 300));
    } catch (e) { await logFault(env, user.id, "coach", "claude_failed", String(e.message || e)); }
  }
  if (!text && env.AI) {
    try { const out = await env.AI.run(COACH_FALLBACK, { messages: [{ role: "system", content: COACH_SPEC }, ...msgs], max_tokens: 600, temperature: 0.3 }); text = String(out?.response || "").trim(); }
    catch (e) { await logFault(env, user.id, "coach", "ai_failed", String(e.message || e)); }
  }
  if (!text) return err(502, "empty", "The coach didn't answer. Try again.");
  return json({ text });
}

/* ------------------------------------------------------------------ workout description -> structured plan (Claude) */
const PLAN_SPEC = `Turn an athlete's description of today's planned workout (cyclist or runner, any language, possibly dictated by voice and messy) into JSON. Reply with JSON only, no prose, no code fences.
Schema: {"workouts":[{"type":"recovery"|"endurance"|"tempo"|"threshold"|"vo2"|"strength"|"rest","sport":"ride"|"run"|null,"title":"short title in the athlete's language, max 40 chars","totalMinutes":number,"segments":[ {"minutes":number,"zone":"z1"|"z2"|"tempo"|"sweetspot"|"threshold"|"vo2"|"anaerobic"} OR {"repeat":number,"segments":[...same, may nest once...]} ]}],"note":"only if something was unclear, one short sentence in the athlete's language, else empty"}
Rules:
- Use repeat blocks instead of writing intervals out: "4x8 min threshold, 4 min easy" = {"repeat":4,"segments":[{"minutes":8,"zone":"threshold"},{"minutes":4,"zone":"z1"}]}. "3 sets of 5x30/30, 5 min between sets" = {"repeat":3,"segments":[{"repeat":5,"segments":[{"minutes":0.5,"zone":"vo2"},{"minutes":0.5,"zone":"z1"}]},{"minutes":5,"zone":"z1"}]}. Keep the JSON compact.
- Fill warm-up and cool-down as z2 (or z1 if they say easy) so segments add up to totalMinutes. If no total is given, use the sum plus 15 min warm-up and 10 min cool-down.
- 30/30s, 40/20s etc.: work part = vo2 (or anaerobic if 30 s or less at "all out"/sprints), rest part z1.
- Zones by %FTP or effort: z1 <55%, z2 56-75%, tempo 76-87%, sweetspot 88-94%, threshold 95-105%, vo2 106-120%, anaerobic >120% or sprints. RPE/HR words map the same way.
- "type" is the hardest zone with meaningful time (sweetspot counts as threshold; anaerobic as vo2). Gym/weights = strength with one segment of z1 for its length.
- "sport" is set per workout: "run" for running/jogging, "ride" for cycling, null for strength and rest. If the athlete doesn't say, use the Sport given with the workout; if that is "both" or unknown, judge from the wording (pace per km = run, watts/FTP = ride), else null.
- Two separate sessions (e.g. morning ride + evening gym) = two workouts.
- Never invent intervals the athlete didn't describe. If it's impossible to understand, return {"workouts":[],"note":"..."}.`;
async function parsePlan(req, env, user) {
  if (!env.ANTHROPIC_API_KEY) return err(503, "coach_off", "This needs the coach switched on.");
  const b = await req.json().catch(() => ({})), text = String(b.text || "").trim().slice(0, 2000);
  if (!text) return err(400, "bad_request", "Describe the workout first.");
  const day = ymd(now()), key = "coach-usage";
  const u = await env.DB.prepare("SELECT json FROM app_state WHERE user_id = ? AND key = ?").bind(user.id, key).first();
  const used = u ? JSON.parse(u.json) : {}; const n = used.day === day ? used.n : 0;
  if (n >= COACH_PER_DAY) return err(429, "rate_limited", "That's enough AI requests for today. Use the buttons instead.");
  await env.DB.prepare("INSERT INTO app_state (user_id, key, json, updated_at) VALUES (?,?,?,?) ON CONFLICT(user_id, key) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at").bind(user.id, key, JSON.stringify({ day, n: n + 1 }), now()).run();
  const r = await fetch("https://api.anthropic.com/v1/messages", { method: "POST", headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
    body: JSON.stringify({ model: env.PLAN_MODEL || "claude-haiku-5-5", max_tokens: 3000, system: PLAN_SPEC, messages: [{ role: "user", content: `FTP: ${b.ftp || "unknown"} W. Sport: ${b.sport || "unknown"}.\nWorkout: ${text}` }] }) }).catch(() => null);
  const j = r ? await r.json().catch(() => ({})) : {};
  if (!r || !r.ok) { await logFault(env, user.id, "plan", `claude_${r ? r.status : "net"}`, String(j?.error?.message || "").slice(0, 300)); return err(502, "ai_failed", "Couldn't read that. Try again or use the buttons."); }
  const out = (j.content || []).filter((c) => c.type === "text").map((c) => c.text).join("").replace(/^```(json)?|```$/g, "").trim();
  let plan; try { plan = JSON.parse(out.slice(out.indexOf("{"), out.lastIndexOf("}") + 1)); } catch { await logFault(env, user.id, "plan", "bad_json", `${j.stop_reason} ${JSON.stringify(j.usage || {})} ${out.slice(0, 200)}`); return err(502, "ai_failed", "Couldn't read that. Try rephrasing."); }
  const Z = ["z1", "z2", "tempo", "sweetspot", "threshold", "vo2", "anaerobic"], T = ["rest", "recovery", "endurance", "tempo", "threshold", "vo2", "strength"];
  const ws = (Array.isArray(plan.workouts) ? plan.workouts : []).slice(0, 3).filter((w) => T.includes(w.type)).map((w) => {
    const flat = (arr, d) => (Array.isArray(arr) ? arr : []).flatMap((g) => g && g.repeat && d < 3 ? Array.from({ length: Math.min(50, +g.repeat || 1) }, () => flat(g.segments, d + 1)).flat() : [g]);
    const segs = flat(w.segments, 0).filter((g) => g && Z.includes(g.zone) && +g.minutes > 0).slice(0, 400).map((g) => ({ m: Math.min(600, +g.minutes), z: g.zone }));
    const tot = Math.round(Math.min(600, +w.totalMinutes || segs.reduce((a, g) => a + g.m, 0)));
    return { type: w.type, sport: w.sport === "run" || w.sport === "ride" ? w.sport : null, title: String(w.title || "").slice(0, 40), min: tot, segs };
  });
  return json({ workouts: ws, note: String(plan.note || "").slice(0, 200) });
}

/* ------------------------------------------------------------------ data shaping (same shape as the Garmin connector) */
async function rows(env, uid, kind, fromDay, toDay) {
  const r = await env.DB.prepare("SELECT json FROM garmin_data WHERE user_id = ? AND kind = ? AND day >= ? AND day <= ? ORDER BY day").bind(uid, kind, fromDay, toDay).all();
  return (r.results || []).map((x) => JSON.parse(x.json));
}
const offsetMean = (map, from, to) => {
  if (!map) return null;
  const v = Object.entries(map).filter(([o]) => (from == null || +o >= from) && (to == null || +o <= to)).map(([, x]) => +x).filter((x) => x > 0);
  return mean(v);
};
async function sleepNights(env, uid, a, b) {
  const [sl, hr, dl] = await Promise.all([rows(env, uid, "sleeps", a, b), rows(env, uid, "hrv", a, b), rows(env, uid, "dailies", a, b)]);
  const hrvBy = Object.fromEntries(hr.map((h) => [h.calendarDate, h.lastNightAvg]));
  const rhrBy = Object.fromEntries(dl.map((d) => [d.calendarDate, d.restingHeartRateInBeatsPerMinute]));
  const byDay = {}, all = {};
  for (const s of sl) { const d = s.calendarDate; if (!d) continue; (all[d] = all[d] || []).push(s); if (!byDay[d] || (s.durationInSeconds || 0) > (byDay[d].durationInSeconds || 0)) byDay[d] = s; }
  // Naps Garmin detected on day d (after that morning's wake-up): separate short sleep summaries for the same date that
  // start after the main sleep ended, plus any nap list Garmin includes in the summary itself.
  const napsOf = (d) => {
    const main = byDay[d], end = main && main.startTimeInSeconds != null ? main.startTimeInSeconds + (main.durationInSeconds || 0) + (main.awakeDurationInSeconds || 0) : null, out = [];
    for (const x of all[d] || []) {
      if (x === main) continue;
      const isNap = /nap/i.test(String(x.sleepType || x.type || x.validation || "")) || ((x.durationInSeconds || 0) < 3 * 3600 && end != null && x.startTimeInSeconds > end);
      if (isNap && x.durationInSeconds > 0) out.push({ start: x.startTimeInSeconds, off: x.startTimeOffsetInSeconds || 0, sec: x.durationInSeconds });
    }
    for (const list of [main?.naps, main?.napList, main?.dailyNapDTOS]) if (Array.isArray(list)) for (const n of list) {
      const sec = n.durationInSeconds ?? n.napTimeSec ?? n.napTimeSeconds ?? 0, st = n.startTimeInSeconds ?? (n.napStartTimestampGMT ? Date.parse(n.napStartTimestampGMT) / 1000 : null);
      if (sec > 0 && !out.some((o) => st != null && o.start != null && Math.abs(o.start - st) < 1800)) out.push({ start: st, off: n.startTimeOffsetInSeconds ?? main.startTimeOffsetInSeconds ?? 0, sec });
    }
    if (!out.length && main?.napTimeSeconds > 0) out.push({ start: null, off: 0, sec: main.napTimeSeconds });
    return out.map((o) => ({ start_local: o.start != null ? new Date((o.start + o.off) * 1000).toISOString().slice(11, 16) : null, seconds: o.sec }));
  };
  return Object.values(byDay).sort((x, y) => (x.calendarDate < y.calendarDate ? -1 : 1)).map((s) => {
    const dur = s.durationInSeconds || 0, awake = s.awakeDurationInSeconds || 0, start = s.startTimeInSeconds;
    const spo2 = offsetMean(s.timeOffsetSleepSpo2), resp = offsetMean(s.timeOffsetSleepRespiration);
    const naps = napsOf(s.calendarDate);
    return {
      date: s.calendarDate, sleep_seconds: dur, nap_seconds: naps.reduce((a, n) => a + n.seconds, 0), naps,
      sleep_start: start != null ? start * 1000 : null, sleep_end: start != null ? (start + dur + awake) * 1000 : null,
      sleep_score: s.overallSleepScore?.value ?? null,
      deep_sleep_seconds: s.deepSleepDurationInSeconds || 0, light_sleep_seconds: s.lightSleepDurationInSeconds || 0,
      rem_sleep_seconds: s.remSleepInSeconds || 0, awake_seconds: awake, awake_count: null,
      resting_heart_rate_bpm: rhrBy[s.calendarDate] ?? null, avg_overnight_hrv: hrvBy[s.calendarDate] ?? null,
      avg_spo2_percent: spo2 != null ? Math.round(spo2 * 10) / 10 : null, avg_resp: resp,
      sleep_hours: Math.round(dur / 36) / 100,
    };
  });
}
const TYPE = (t) => String(t || "").toLowerCase();
async function activities(env, uid, a, b) {
  const [acts, det] = await Promise.all([rows(env, uid, "activities", a, b), rows(env, uid, "activityDetails", a, b)]);
  const detBy = Object.fromEntries(det.map((d) => [String(d.activityId ?? d.summary?.activityId), d]));
  const list = acts.map((x) => {
    const id = String(x.activityId ?? x.summaryId), off = x.startTimeOffsetInSeconds || 0, d = detBy[id];
    const local = new Date((x.startTimeInSeconds + off) * 1000).toISOString().replace("T", " ").slice(0, 19);
    return {
      id, name: x.activityName || x.activityType || "Activity", type: TYPE(x.activityType), start_time: local,
      duration_seconds: x.durationInSeconds || 0, distance_meters: x.distanceInMeters ?? null, calories: x.activeKilocalories ?? null,
      avg_hr_bpm: x.averageHeartRateInBeatsPerMinute ?? null, max_hr_bpm: x.maxHeartRateInBeatsPerMinute ?? d?.maxHr ?? null,
      avg_speed_mps: x.averageSpeedInMetersPerSecond ?? null, device: x.deviceName ?? null,
      _power: d?.power || null, _avgPower: x.averagePowerInWatts ?? null,
    };
  });
  return list.sort((p, q) => (p.start_time < q.start_time ? 1 : -1));
}

async function tool(env, user, name, args) {
  const uid = user.id, today = ymd(now() + 14 * 3600e3);   // generous "today" so late time zones get the newest night
  switch (name) {
    case "get_sleep_summary_range": {
      const nights = await sleepNights(env, uid, args.start_date, args.end_date || today);
      return { nights: nights.map(({ avg_resp, ...n }) => n) };
    }
    case "get_respiration_trend": {
      const nights = await sleepNights(env, uid, args.start_date, args.end_date || today);
      return { trend: nights.filter((n) => n.avg_resp).map((n) => ({ date: n.date, avg_sleep_breaths_per_min: Math.round(n.avg_resp * 10) / 10 })) };
    }
    case "get_activities_by_date": {
      const list = await activities(env, uid, args.start_date, args.end_date || today);
      return { activities: list.map(({ _power, _avgPower, ...a }) => a) };
    }
    case "get_activity": {
      const id = String(args.activity_id);
      const list = await activities(env, uid, addDays(today, -60), today);
      const a = list.find((x) => x.id === id);
      if (!a) return {};
      return { normalized_power_watts: a._power?.np ?? null, avg_power_watts: a._power?.avg ?? a._avgPower ?? null, avg_hr_bpm: a.avg_hr_bpm };
    }
    case "get_power_duration_curve": {
      const list = (await activities(env, uid, addDays(today, -120), today)).filter((a) => a._power && /cycl|bik|ride/.test(a.type)).slice(0, args.num_activities || 30);
      const keys = ["5s", "1min", "5min", "20min", "60min"], sb = {};
      for (const k of keys) { const m = Math.max(0, ...list.map((a) => a._power[k] || 0)); if (m > 0) sb[k] = { watts: m }; }
      return { activities_analyzed: list.length, season_bests: sb };
    }
    case "get_stats_range": {
      const dl = await rows(env, uid, "dailies", args.start_date, args.end_date || today);
      return { days: dl.map((d) => ({ date: d.calendarDate, steps: d.steps ?? 0, has_data: true, is_partial: (d.durationInSeconds || 86400) < 86000, resting_hr: d.restingHeartRateInBeatsPerMinute ?? null })) };
    }
    case "get_stress_data": {
      const st = (await rows(env, uid, "stressDetails", args.date || today, args.date || today))[0];
      if (!st) return {};
      const t0 = (st.startTimeInSeconds || 0) * 1000;
      return { stressValuesArray: Object.entries(st.timeOffsetStressLevelValues || {}).map(([o, v]) => [t0 + +o * 1000, +v]) };
    }
    case "get_scheduled_workouts": return { scheduled_workouts: [], unavailable: "manual" };
    case "get_training_status": return {};           // the app computes its own load ratio
    case "get_activity_hr_in_timezones": return [];  // zones card hides without data
    case "get_user_profile": return { userData: {} }; // profile comes from the user's own settings
    case "get_cycling_ftp": return {};
    case "get_heart_rate_zones": return {};
    default: return { error: `unknown tool ${name}` };
  }
}

/* ------------------------------------------------------------------ app state, faults, account */
async function logFault(env, uid, source, code, msg, extra = {}) {
  try {
    await env.DB.prepare("INSERT INTO faults (user_id, source, code, msg, view, ua, app_version, at) VALUES (?,?,?,?,?,?,?,?)")
      .bind(uid, String(source || "").slice(0, 60), String(code || "").slice(0, 60), String(msg || "").slice(0, 500), String(extra.view || "").slice(0, 30), String(extra.ua || "").slice(0, 160), String(extra.v || APP_VERSION).slice(0, 20), now()).run();
  } catch (_) {}
}
function deleteUserStmts(env, uid) {
  return ["garmin_data", "app_state", "sessions", "push_subs"].map((t) => env.DB.prepare(`DELETE FROM ${t} WHERE user_id = ?`).bind(uid))
    .concat([env.DB.prepare("DELETE FROM users WHERE id = ?").bind(uid)]);
}
async function deleteAccount(env, user) {
  try { // tell Garmin to stop sending data for this user
    const tok = await garminAccess(env, user);
    if (tok) await fetch(`${GARMIN_API}/wellness-api/rest/user/registration`, { method: "DELETE", headers: { authorization: `Bearer ${tok}` } });
  } catch (_) {}
  await env.DB.batch(deleteUserStmts(env, user.id));
  return json({ ok: true });
}

/* ------------------------------------------------------------------ router */
export default {
  async fetch(req, env, ctx) {
    ctxRef.ctx = ctx;
    ctxRef.origin = new URL(req.url).origin;
    const url = new URL(req.url), p = url.pathname, m = req.method;
    try {
      if (p === "/auth/garmin/start") return authStart(req, env);
      if (p === "/auth/garmin/callback") return authCallback(req, env);
      if (p.startsWith("/garmin/push/") && m === "POST") return garminPush(req, env, p.split("/")[3]);
      if (p === "/auth/link/claim" && m === "POST") {
        const b = await req.json().catch(() => ({})), link = String(b.link || "").slice(0, 64);
        const r = link ? await env.DB.prepare("SELECT session, created_at FROM link_sessions WHERE link = ?").bind(link).first() : null;
        if (!r || now() - r.created_at > 20 * 60e3) return json({ session: null });
        await env.DB.prepare("DELETE FROM link_sessions WHERE link = ?").bind(link).run();
        return json({ session: r.session });
      }
      if (p === "/api/health") return json({ ok: true, version: APP_VERSION });

      if (p === "/api/admin/faults") { // owner's fault feed: /api/admin/faults?key=ADMIN_KEY&since=<ms>
        if (!env.ADMIN_KEY || url.searchParams.get("key") !== env.ADMIN_KEY) return err(404, "not_found", "Not found");
        const since = url.searchParams.has("since") ? +url.searchParams.get("since") || 0 : now() - 3600e3;
        const r = await env.DB.prepare("SELECT * FROM faults WHERE at >= ? ORDER BY at DESC LIMIT 200").bind(since).all();
        const users = await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first();
        return json({ faults: r.results || [], users: users?.n ?? 0 });
      }

      if (p === "/api/unsubscribe") { // one-tap unsubscribe from product updates (link in every email)
        const uid = url.searchParams.get("u"), ok = await checkUnsub(env, uid, url.searchParams.get("t"));
        if (ok) await env.DB.prepare("UPDATE users SET email_updates = 0 WHERE id = ?").bind(uid).run();
        const msg = ok ? "You're unsubscribed from Greenlit updates. You'll still get rare, important account messages." : "This unsubscribe link isn't valid. Email support@getgreenlit.net and we'll sort it out.";
        if (m === "POST") return json({ ok });
        return new Response(`<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>Greenlit</title><body style="font-family:-apple-system,Helvetica,Arial,sans-serif;background:#0b0d11;color:#e8edf5;padding:40px 22px;max-width:520px;margin:auto"><h2 style="color:#2ee696">Greenlit</h2><p>${msg}</p><p><a style="color:#2ee696" href="/">Open Greenlit</a></p></body>`, { headers: { "content-type": "text/html; charset=utf-8" } });
      }
      if (p === "/api/admin/broadcast" && m === "POST") { // owner sends an email: {subject,title,html,text,audience:"updates"|"all",test:"you@x"}
        if (!env.ADMIN_KEY || url.searchParams.get("key") !== env.ADMIN_KEY) return err(404, "not_found", "Not found");
        const b = await req.json().catch(() => ({}));
        if (!b.subject || !b.html) return err(400, "bad_request", "subject and html are required");
        const list = b.test ? [{ id: null, email: b.test }] : ((await env.DB.prepare(`SELECT id, email FROM users WHERE email IS NOT NULL ${b.audience === "all" ? "" : "AND email_updates = 1"}`).all()).results || []);
        let sent = 0; const errors = [];
        for (const u of list) { const r = await sendEmail(env, { to: u.email, subject: b.subject, title: b.title, html: b.html, text: b.text, uid: u.id, marketing: b.audience !== "all" }); r.ok ? sent++ : errors.push(r.error); await new Promise((z) => setTimeout(z, 600)); }
        return json({ recipients: list.length, sent, errors: errors.slice(0, 5) });
      }
      if (p === "/api/admin/email-test") { // /api/admin/email-test?key=ADMIN_KEY&to=you@x : sends the welcome email and returns the result
        if (!env.ADMIN_KEY || url.searchParams.get("key") !== env.ADMIN_KEY) return err(404, "not_found", "Not found");
        const to = url.searchParams.get("to");
        if (!to) return json({ hasKey: !!env.RESEND_API_KEY, keyPrefix: env.RESEND_API_KEY ? String(env.RESEND_API_KEY).slice(0, 3) : null });
        try { return json(await sendEmail(env, { to, ...welcomeEmail(null) })); } catch (x) { return json({ ok: false, threw: String(x && x.message || x) }); }
      }
      if (p === "/api/admin/coachtest") { // /api/admin/coachtest?key=ADMIN_KEY : is the Claude key working?
        if (!env.ADMIN_KEY || url.searchParams.get("key") !== env.ADMIN_KEY) return err(404, "not_found", "Not found");
        if (!env.ANTHROPIC_API_KEY) return json({ hasKey: false });
        const r = await fetch("https://api.anthropic.com/v1/messages", { method: "POST", headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
          body: JSON.stringify({ model: env.COACH_MODEL || "claude-sonnet-5-5", max_tokens: 1500, system: COACH_SPEC, messages: [{ role: "user", content: "In one sentence: what does an Effort of 72 mean in Greenlit, and is it Garmin's training load?" }] }) });
        const j = await r.json().catch(() => ({}));
        return json({ hasKey: true, status: r.status, model: j.model || null, answer: (j.content || []).map((c) => c.text || "").join(""), types: (j.content || []).map((c) => c.type), stop: j.stop_reason, usage: j.usage, error: j.error?.message || null });
      }
      if (p === "/api/admin/plantest") {
        if (!env.ADMIN_KEY || url.searchParams.get("key") !== env.ADMIN_KEY) return err(404, "not_found", "Not found");
        return parsePlan(new Request("https://internal/", { method: "POST", body: JSON.stringify({ text: url.searchParams.get("text") || "", ftp: 357, sport: "ride" }) }), env, { id: "admin" });
      }
      if (p === "/api/admin/ping") { // /api/admin/ping?key=ADMIN_KEY : test the owner's warning notification
        if (!env.ADMIN_KEY || url.searchParams.get("key") !== env.ADMIN_KEY) return err(404, "not_found", "Not found");
        if (url.searchParams.get("morning")) return json(await pingUser(env, OWNER_ID, { title: "Your Greenlit score is ready", body: "Open it and do the 10-second morning check to make today's call more accurate.", url: "/#today" }));
        return json(await pingOwner(env, "⚠️ Greenlit: no Garmin data", "Test warning: this is what you'll get if Garmin stops sending data for 4 hours."));
      }
      if (p === "/api/admin/repull") { // /api/admin/repull?key=ADMIN_KEY&hours=24 : re-fetch recent uploads (by upload time) after missed pushes
        if (!env.ADMIN_KEY || url.searchParams.get("key") !== env.ADMIN_KEY) return err(404, "not_found", "Not found");
        const hours = Math.min(48, +url.searchParams.get("hours") || 24), end = Math.floor(now() / 1000), res = {};
        const job = (async () => {
        const users = (await env.DB.prepare("SELECT * FROM users").all()).results || [];
        for (const u of users) {
          const tok = await garminAccess(env, u).catch(() => null); if (!tok) { res[u.id] = "no token"; continue; }
          const body = {}, codes = {};
          await Promise.all(["sleeps", "hrv", "dailies", "activities", "activityDetails", "stressDetails", "respiration", "pulseOx", "userMetrics"].map(async (type) => {
            codes[type] = [];
            for (let stop = end; stop > end - hours * 3600; stop -= 86400) {
              const start = Math.max(end - hours * 3600, stop - 86400);
              const r = await fetch(`${GARMIN_API}/wellness-api/rest/${type}?uploadStartTimeInSeconds=${start}&uploadEndTimeInSeconds=${stop}`, { headers: { authorization: `Bearer ${tok}` } }).catch(() => null);
              codes[type].push(r ? r.status : "err");
              if (r && r.ok) { const items = await r.json().catch(() => []); if (Array.isArray(items) && items.length) (body[type] ||= []).push(...items.map((it) => ({ userId: u.garmin_user_id, ...it }))); }
              else if (r) codes[type].push((await r.text()).slice(0, 120));
            }
          }));
          const n = Object.values(body).reduce((a, x) => a + x.length, 0);
          if (n) await garminPush(new Request("https://internal/", { method: "POST", body: JSON.stringify(body) }), env, env.PUSH_KEY);
          res[u.id] = { items: n, codes };
        }
        await env.DB.prepare("INSERT INTO app_state (user_id, key, json, updated_at) VALUES (?,?,?,?) ON CONFLICT(user_id, key) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at").bind("admin", "_repull", JSON.stringify(res), now()).run();
        })().catch((e) => logFault(env, null, "repull", "repull_error", String(e.message || e)));
        ctx.waitUntil(job);
        return json({ started: true });
      }
      if (p === "/api/admin/backfill") { // /api/admin/backfill?key=ADMIN_KEY&user=<id>&days=60  (or user=all)
        if (!env.ADMIN_KEY || url.searchParams.get("key") !== env.ADMIN_KEY) return err(404, "not_found", "Not found");
        const who = url.searchParams.get("user"), days = Math.min(365, +url.searchParams.get("days") || 60);
        const list = who === "all" ? (await env.DB.prepare("SELECT * FROM users").all()).results : [await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(who).first()].filter(Boolean);
        const res = {}; for (const u of list) res[u.id] = await backfill(env, u, days).catch((e) => ({ ok: false, error: String(e.message || e) }));
        return json(res);
      }
      if (p.startsWith("/api/")) {
        if (p === "/api/fault" && m === "POST") { // anyone (signed in or not) can report a fault
          const user = await userFromRequest(req, env).catch(() => null);
          const b = await req.json().catch(() => ({}));
          await logFault(env, user?.id || null, b.where, b.code, b.msg, b);
          return json({ ok: true });
        }
        const user = await userFromRequest(req, env);
        if (!user) return err(401, "unauthorized", "Sign in with Garmin first.");
        if (p === "/api/me" && m === "GET") {
          const n = await env.DB.prepare("SELECT COUNT(*) AS n, MAX(day) AS last FROM garmin_data WHERE user_id = ? AND kind = 'sleeps'").bind(user.id).first();
          const pm = (() => { try { return JSON.parse(user.perms || "null"); } catch { return null; } })();
          const bf = await env.DB.prepare("SELECT json FROM app_state WHERE user_id = ? AND key = '_backfill'").bind(user.id).first();
          // Garmin names the device only on activities (not on sleep/daily summaries), so list the activity devices.
          const dv = ((await env.DB.prepare("SELECT DISTINCT json_extract(json, '$.deviceName') AS d FROM garmin_data WHERE user_id = ? AND kind = 'activities' AND json_extract(json, '$.deviceName') IS NOT NULL").bind(user.id).all()).results || []).map((r) => r.d).filter(Boolean);
          return json({ devices: dv, name: user.first_name || null, email: user.email || null, emailUpdates: !!user.email_updates, history: pm ? pm.includes("HISTORICAL_DATA_EXPORT") : null, backfill: bf ? JSON.parse(bf.json) : null, id: user.id, device: user.device, owner: !!env.OWNER_GARMIN_ID && user.garmin_user_id === env.OWNER_GARMIN_ID, nights: n?.n || 0, lastNight: n?.last || null, createdAt: user.created_at });
        }
        if (p === "/api/me" && m === "DELETE") return deleteAccount(env, user);
        if (p === "/api/backfill" && m === "POST") {
          const pm = (() => { try { return JSON.parse(user.perms || "[]"); } catch { return []; } })();
          if (!pm.includes("HISTORICAL_DATA_EXPORT")) return err(403, "no_history_permission", "Turn on Historical Data for Greenlit in Garmin Connect first.");
          return json(await backfill(env, user, 60));
        }
        if (p === "/api/logout" && m === "POST") {
          const tok = (req.headers.get("authorization") || "").slice(7);
          await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(tok)).run();
          return json({ ok: true });
        }
        if (p === "/api/coach" && m === "POST") return coach(req, env, user);
        if (p === "/api/plan/parse" && m === "POST") return parsePlan(req, env, user);
        if (p === "/api/me/email" && m === "POST") { // optional email: account notices, and product updates only if opted in
          const b = await req.json().catch(() => ({})), e = String(b.email || "").trim().toLowerCase().slice(0, 200);
          if (e && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e)) return err(400, "bad_email", "That email doesn't look right.");
          const nm = String(b.name || "").trim().slice(0, 40) || null;
          await env.DB.prepare("UPDATE users SET email = ?, email_updates = ?, email_at = ?, first_name = ? WHERE id = ?").bind(e || null, e && b.updates ? 1 : 0, now(), nm, user.id).run();
          if (e && (e !== (user.email || "") || !user.welcome_at)) { // new/changed address, or never welcomed: send the welcome email
            const w = welcomeEmail(nm);
            ctxRef.ctx?.waitUntil(sendEmail(env, { to: e, ...w, uid: user.id }).then(async (r) => {
              if (r.ok) await env.DB.prepare("UPDATE users SET welcome_at = ? WHERE id = ?").bind(now(), user.id).run();
              else await logFault(env, user.id, "email", "welcome_failed", r.error);
            }).catch((x) => logFault(env, user.id, "email", "welcome_error", String(x && (x.stack || x.message) || x))));
          }
          return json({ ok: true, email: e || null, emailUpdates: !!(e && b.updates), name: nm });
        }
        if (p === "/api/push/key" && m === "GET") return json({ key: (await vapid(env)).pub });
        if (p === "/api/push/subscribe" && m === "POST") {
          const b = await req.json().catch(() => ({})), s = b.subscription || {};
          if (!/^https:\/\//.test(s.endpoint || "") || !s.keys?.p256dh || !s.keys?.auth) return err(400, "bad_request", "Bad subscription");
          await env.DB.prepare("INSERT INTO push_subs (endpoint, user_id, p256dh, auth, created_at) VALUES (?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id, p256dh=excluded.p256dh, auth=excluded.auth")
            .bind(s.endpoint, user.id, s.keys.p256dh, s.keys.auth, now()).run();
          return json({ ok: true });
        }
        if (p === "/api/push/subscribe" && m === "DELETE") {
          const b = await req.json().catch(() => ({}));
          await env.DB.prepare("DELETE FROM push_subs WHERE user_id = ? AND endpoint = ?").bind(user.id, String(b.endpoint || "")).run();
          return json({ ok: true });
        }
        if (p === "/api/push/test" && m === "POST") return json(await pingUser(env, user.id, { title: "Greenlit", body: "Notifications are on. You'll get one each morning when your score is ready.", url: "/#today" }));
        if (p.startsWith("/api/tool/") && m === "POST") {
          const name = p.slice(10), args = await req.json().catch(() => ({}));
          return json(await tool(env, user, name, args || {}));
        }
        if (p === "/api/state" && m === "GET") {
          const r = await env.DB.prepare("SELECT key, json FROM app_state WHERE user_id = ? LIMIT 2000").bind(user.id).all();
          return json({ docs: (r.results || []).map((x) => ({ id: x.key, data: JSON.parse(x.json) })) });
        }
        const sm = p.match(/^\/api\/state\/([A-Za-z0-9_.:@+~-]{1,80})$/);
        if (sm) {
          const key = sm[1];
          if (m === "GET") { const r = await env.DB.prepare("SELECT json FROM app_state WHERE user_id = ? AND key = ?").bind(user.id, key).first(); return json({ exists: !!r, data: r ? JSON.parse(r.json) : null }); }
          if (m === "PUT") {
            const text = await req.text(); if (text.length > 200000) return err(413, "too_large", "Too large");
            JSON.parse(text);
            await env.DB.prepare("INSERT INTO app_state (user_id, key, json, updated_at) VALUES (?,?,?,?) ON CONFLICT(user_id, key) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at").bind(user.id, key, text, now()).run();
            return json({ ok: true });
          }
          if (m === "DELETE") { await env.DB.prepare("DELETE FROM app_state WHERE user_id = ? AND key = ?").bind(user.id, key).run(); return json({ ok: true }); }
        }
        return err(404, "not_found", "Not found");
      }
      return env.ASSETS.fetch(req);
    } catch (e) {
      ctx.waitUntil(logFault(env, null, "server:" + p, e.code || "exception", String(e.stack || e.message || e)));
      return err(500, "server_error", "Something went wrong on our side. It has been reported.");
    }
  },
  async scheduled(_ev, env) {
    // Failsafe monitors: anything odd becomes a fault, which the owner's hourly alert picks up.
    try {
      const silent = await env.DB.prepare(`SELECT u.id, u.created_at, (SELECT MAX(received_at) FROM garmin_data g WHERE g.user_id = u.id) AS last
        FROM users u WHERE u.created_at < ?`).bind(now() - 36 * 3600e3).all();
      for (const u of silent.results || []) {
        if (!u.last || u.last < now() - 36 * 3600e3) {
          const already = await env.DB.prepare("SELECT 1 FROM faults WHERE code = 'no_garmin_data' AND user_id = ? AND at > ?").bind(u.id, now() - 24 * 3600e3).first();
          if (!already) await logFault(env, u.id, "monitor", "no_garmin_data", u.last ? `No Garmin data for ${Math.round((now() - u.last) / 3600e3)} h` : "Connected 36 h+ ago but Garmin has never sent data. Check the push endpoints in Garmin's API configuration tool.");
        }
      }
      // Nothing from Garmin for anyone in 4 h = the webhook address is broken (happened once when workers.dev got switched off)
      const g = await env.DB.prepare("SELECT MAX(received_at) AS last FROM garmin_data").first();
      if (g && g.last && g.last < now() - 4 * 3600e3) {
        const seen = await env.DB.prepare("SELECT 1 FROM faults WHERE code = 'garmin_silent' AND at > ?").bind(now() - 12 * 3600e3).first();
        if (!seen) { const h = Math.round((now() - g.last) / 3600e3); await logFault(env, null, "monitor", "garmin_silent", `No Garmin data from any user for ${h} h. Check the Garmin push endpoints and that the workers.dev address is enabled.`); await pingOwner(env, "⚠️ Greenlit: no Garmin data", `Nothing has arrived from Garmin for ${h} hours. Check the push endpoints.`).catch(() => {}); }
      }
      const exp = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE refresh_expires IS NOT NULL AND refresh_expires < ?").bind(now() + 3 * 864e5).first();
      if (exp && exp.n) await logFault(env, null, "monitor", "garmin_refresh_expiring", `${exp.n} user(s) need to reconnect Garmin within 3 days`);
    } catch (e) { await logFault(env, null, "monitor", "monitor_failed", String(e.message || e)); }
    await env.DB.batch([
      env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now()),
      env.DB.prepare("DELETE FROM oauth_state WHERE created_at < ?").bind(now() - 3600e3),
      env.DB.prepare("DELETE FROM link_sessions WHERE created_at < ?").bind(now() - 3600e3),
      env.DB.prepare("DELETE FROM faults WHERE at < ?").bind(now() - 90 * 864e5),
    ]);
  },
};
