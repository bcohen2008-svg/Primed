// Email through Resend (RESEND_API_KEY secret). From hello@getgreenlit.net, replies go to support@.
// Product updates only go to people who opted in; every email carries a one-tap unsubscribe link.
const SITE = "https://getgreenlit.net";
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

async function sig(env, uid) {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode("unsub:" + (env.TOKEN_KEY || "")), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(uid))).slice(0, 22);
}
export async function unsubUrl(env, uid) { return `${SITE}/api/unsubscribe?u=${encodeURIComponent(uid)}&t=${await sig(env, uid)}`; }
export async function checkUnsub(env, uid, t) { return !!uid && !!t && t === (await sig(env, uid)); }

function layout(title, bodyHtml, unsub) {
  return `<!doctype html><html><body style="margin:0;background:#0a0f1c;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#e8edf5">
<div style="max-width:560px;margin:0 auto;padding:28px 22px">
<div style="font:800 22px/1 Helvetica,Arial,sans-serif;letter-spacing:.5px;color:#2ee696;margin-bottom:22px">GREENLIT</div>
<h1 style="font-size:22px;margin:0 0 14px;color:#fff">${esc(title)}</h1>
<div style="font-size:15px;line-height:1.6;color:#c9d2dc">${bodyHtml}</div>
<p style="margin:26px 0 0"><a href="${SITE}" style="display:inline-block;background:#16c47f;color:#0a0f1c;text-decoration:none;font-weight:700;padding:12px 18px;border-radius:10px">Open Greenlit</a></p>
<p style="font-size:12px;color:#7d8794;margin-top:30px;line-height:1.5">Greenlit · Israel · <a href="mailto:support@getgreenlit.net" style="color:#7d8794">support@getgreenlit.net</a><br>
Greenlit is a training tool, not medical advice. Garmin is a trademark of Garmin Ltd.; Greenlit is not affiliated with Garmin.<br>
${unsub ? `<a href="${unsub}" style="color:#7d8794">Unsubscribe from updates</a> · ` : ""}<a href="${SITE}/privacy.html" style="color:#7d8794">Privacy</a></p>
</div></body></html>`;
}

export async function sendEmail(env, { to, subject, title, html, text, uid, marketing }) {
  if (!env.RESEND_API_KEY) return { ok: false, error: "no_key" };
  const unsub = uid ? await unsubUrl(env, uid) : null;
  const headers = unsub ? { "List-Unsubscribe": `<${unsub}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" } : {};
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({
      from: "Greenlit <hello@getgreenlit.net>", reply_to: "support@getgreenlit.net", to: [to], subject,
      html: layout(title || subject, html, marketing ? unsub : unsub), text: (text || "") + (unsub ? `\n\nUnsubscribe from updates: ${unsub}` : ""), headers,
    }),
  });
  return r.ok ? { ok: true } : { ok: false, error: `http_${r.status}: ${(await r.text().catch(() => "")).slice(0, 200)}` };
}

export function welcomeEmail(name) {
  return {
    subject: "Welcome to Greenlit",
    title: name ? `Welcome, ${name}! Here's how to get the most out of Greenlit` : "You're in. Here's how to get the most out of Greenlit",
    html: `<p>Thanks for adding your email. A few tips for your first weeks:</p>
<ul style="padding-left:18px">
<li><b>Wear your watch to sleep.</b> Your score comes from last night's HRV, resting heart rate and sleep.</li>
<li><b>Do the 10-second morning check.</b> In your first week it counts for 40% of the score, while Greenlit learns your body.</li>
<li><b>Tell it what's planned</b> on Today, and it checks the session against your readiness.</li>
<li><b>Rate your sessions</b> after training. That's how the score gets more accurate for you.</li>
<li><b>Turn on the morning notification</b> in Profile, so you know when your score is ready.</li>
</ul>
<p>Anything odd or confusing? Reply to this email or use Profile → Send feedback.</p>`,
    text: "Thanks for adding your email. Tips: wear your watch to sleep; do the morning check (40% of the score in week one); add today's planned session; rate your sessions; turn on the morning notification in Profile. Reply to this email with any feedback. Open Greenlit: https://getgreenlit.net",
  };
}
