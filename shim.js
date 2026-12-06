// Web shim: lets the same Greenlit app run on its own site. Inside Claude, window.claude already exists and this does nothing.
(function () {
  if (window.claude) return;
  // Old address (workers.dev): move to the real domain, carrying any sign-in in the link.
  if (/\.workers\.dev$/.test(location.hostname)) { location.replace("https://getgreenlit.net" + location.pathname + location.search + location.hash); return; }
  const TK = "primed-session";
  const h = new URLSearchParams(location.hash.slice(1));
  const web = { authError: h.get("auth_error"), isNew: h.get("new") === "1" };
  if (h.get("session")) { localStorage.setItem(TK, h.get("session")); history.replaceState(null, "", location.pathname + "#today"); }
  else if (web.authError) history.replaceState(null, "", location.pathname + "#welcome");
  const tok = () => localStorage.getItem(TK);
  async function api(path, opt = {}) {
    const headers = { ...(opt.headers || {}) };
    if (tok()) headers.authorization = "Bearer " + tok();
    if (opt.body) headers["content-type"] = "application/json";
    let r;
    try { r = await fetch(path, { ...opt, headers }); }
    catch (e) { throw { code: "offline", message: "Can't reach Greenlit. Check your connection.", retryable: true }; }
    if (r.status === 401) { localStorage.removeItem(TK); throw { code: "signed_out", message: "Please connect Garmin again." }; }
    if (!r.ok) { let m = ""; try { m = (await r.json()).error.message; } catch (_) {} throw { code: "http_" + r.status, message: m || "Server error " + r.status, retryable: r.status >= 500 }; }
    return r.json();
  }
  let ME = null;
  const me = async () => ME || (ME = await api("/api/me"));
  const keyOf = (path) => { const m = /^data\/users\/[^/]+\/(.+)$/.exec(path); return m ? m[1] : null; };
  const snap = (id, exists, data) => ({ id, exists, data: () => data });
  const enc = encodeURIComponent;
  const db = {
    doc(path) {
      const k = keyOf(path);
      return {
        async get() { if (!k) return snap(path, false, null); const r = await api("/api/state/" + enc(k)); return snap(k, r.exists, r.data); },
        async set(v) { if (k) await api("/api/state/" + enc(k), { method: "PUT", body: JSON.stringify(v) }); },
        async update(v) { if (!k) return; const r = await api("/api/state/" + enc(k)); await api("/api/state/" + enc(k), { method: "PUT", body: JSON.stringify({ ...(r.data || {}), ...v }) }); },
        async delete() { if (k) await api("/api/state/" + enc(k), { method: "DELETE" }); },
      };
    },
    collection(path) {
      const q = {
        orderBy() { return q; }, limit() { return q; }, where() { return q; },
        async get() { if (!/^data\/users\/[^/]+$/.test(path)) return { docs: [] }; const r = await api("/api/state"); return { docs: r.docs.map((d) => snap(d.id, true, d.data)) }; },
      };
      return q;
    },
  };
  const user = { id: async () => (await me()).id, isOwner: async () => !!(await me()).owner };
  const mcp = { async callTool(_server, tool, args) { return { payload: await api("/api/tool/" + tool, { method: "POST", body: JSON.stringify(args || {}) }) }; } };
  const downloads = {
    async save({ filename, data }) {
      const u = URL.createObjectURL(data), a = document.createElement("a");
      a.href = u; a.download = filename; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(u), 4000);
    },
  };
  // AI coach: same interface the app uses inside Claude (sample(messages, {onText})), answered by /api/coach.
  const sample = async (messages, opt = {}) => {
    try { const r = await api("/api/coach", { method: "POST", body: JSON.stringify({ messages }), signal: opt.signal }); if (opt.onText) opt.onText({ text: r.text }); return { text: r.text }; }
    catch (e) { if (e && e.code === "http_429") throw { code: "rate_limited", text: e.message }; if (e && e.name === "AbortError") throw { code: "aborted" }; throw { code: e.code || "error", text: e.message }; }
  };
  // Describe a workout in words (typed or dictated) -> structured plan.
  const planParse = async (body) => api("/api/plan/parse", { method: "POST", body: JSON.stringify(body) });
  // Morning notification (web push). iPhone needs iOS 16.4+ and the home-screen app.
  const pushOK = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
  const u8 = (b) => { b = b.replace(/-/g, "+").replace(/_/g, "/"); while (b.length % 4) b += "="; return Uint8Array.from(atob(b), (c) => c.charCodeAt(0)); };
  async function pushState() {
    if (!pushOK()) return isIOS() && !standalone() ? "needs_home_screen" : "unsupported";
    if (Notification.permission === "denied") return "blocked";
    const reg = await navigator.serviceWorker.getRegistration(); const sub = reg && await reg.pushManager.getSubscription();
    return sub ? "on" : "off";
  }
  async function pushOn() {
    if (!pushOK()) throw { code: "unsupported", message: isIOS() && !standalone() ? "Add Greenlit to your Home Screen first, then turn this on from the app." : "This browser can't show notifications." };
    const perm = await Notification.requestPermission();
    if (perm !== "granted") throw { code: "blocked", message: "Notifications are blocked. Allow them for Greenlit in your phone's Settings." };
    const reg = await navigator.serviceWorker.register("/sw.js"); await navigator.serviceWorker.ready;
    const { key } = await api("/api/push/key");
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: u8(key) });
    await api("/api/push/subscribe", { method: "POST", body: JSON.stringify({ subscription: sub.toJSON() }) });
    return api("/api/push/test", { method: "POST" });
  }
  async function pushOff() {
    const reg = await navigator.serviceWorker.getRegistration(); const sub = reg && await reg.pushManager.getSubscription();
    if (sub) { await api("/api/push/subscribe", { method: "DELETE", body: JSON.stringify({ endpoint: sub.endpoint }) }).catch(() => {}); await sub.unsubscribe(); }
  }
  // Updates: if a newer version is live, reload into it (on open, when brought back, every 10 min, and on refresh).
  async function checkUpdate(force) {
    try {
      const reg = "serviceWorker" in navigator ? await navigator.serviceWorker.getRegistration() : null; if (reg) reg.update().catch(() => {});
      const v = await fetch("/version.json", { cache: "no-store" }).then((r) => r.json());
      if (v && v.build && window.PRIMED_BUILD && v.build !== window.PRIMED_BUILD) { location.reload(); return true; }
    } catch (_) {}
    if (force) location.reload();
    return false;
  }
  setTimeout(() => checkUpdate(false), 3000); setInterval(() => checkUpdate(false), 10 * 60e3);
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") checkUpdate(false); });
  // Home-screen app support
  if ("serviceWorker" in navigator) addEventListener("load", () => navigator.serviceWorker.register("/sw.js").catch(() => {}));
  let deferred = null;
  addEventListener("beforeinstallprompt", (e) => { e.preventDefault(); deferred = e; window.dispatchEvent(new Event("primed-installable")); });
  const standalone = () => matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
  const isIOS = () => /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const install = async () => { if (!deferred) return false; deferred.prompt(); const r = await deferred.userChoice.catch(() => null); deferred = null; return r && r.outcome === "accepted"; };
  // Sign-in that survives the iPhone home-screen app / Safari split.
  const LK = "primed-link";
  const connect = () => { const id = Array.from(crypto.getRandomValues(new Uint8Array(18)), (b) => b.toString(16).padStart(2, "0")).join(""); localStorage.setItem(LK, JSON.stringify({ id, at: Date.now() })); location.href = "/auth/garmin/start?link=" + id; };
  async function claim() {
    if (tok()) { localStorage.removeItem(LK); return false; }
    let l = null; try { l = JSON.parse(localStorage.getItem(LK)); } catch (_) {}
    if (!l || Date.now() - l.at > 20 * 60e3) return false;
    try {
      const r = await fetch("/auth/link/claim", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ link: l.id }) }).then((x) => x.json());
      if (r && r.session) { localStorage.setItem(TK, r.session); localStorage.removeItem(LK); location.replace(location.pathname + "#today"); location.reload(); return true; }
    } catch (_) {}
    return false;
  }
  claim();
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") claim(); });
  addEventListener("focus", claim);
  Object.assign(web, { checkUpdate, pushState, pushOn, pushOff, api, me, signedIn: () => !!tok(), connect, claim, standalone, isIOS, install, canPrompt: () => !!deferred });
  window.PRIMED_WEB = web;
  window.claude = { use: async (n) => { if (n === "downloads") return downloads; if (!tok()) return null; return { mcp, db, user, sample, planParse }[n] || null; } };
})();
