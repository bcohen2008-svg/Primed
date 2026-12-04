# Primed

Training-readiness app for runners and cyclists, built on Garmin data.

- `public/` – the app (built from the single-source `index.html` by `build.py`, plus `shim.js` for web mode)
- `src/worker.js` – Cloudflare Worker: Garmin OAuth2 (PKCE) sign-in, Garmin push receiver, per-user state, fault log
- `schema.sql` – D1 tables (already created in the `primed` database)

## Cloudflare settings
Variables (Settings → Variables and Secrets of the `primed-api` Worker):
- `GARMIN_CLIENT_ID` (plain text) – from the Garmin developer portal
- `GARMIN_CLIENT_SECRET` (secret)
- `TOKEN_KEY` (secret) – any long random string; encrypts Garmin tokens at rest
- `PUSH_KEY` (secret) – random string; part of the Garmin push URL
- `ADMIN_KEY` (secret) – random string; for the fault feed `/api/admin/faults?key=…`
- `OWNER_GARMIN_ID` (optional) – your Garmin user id

## Garmin developer portal
- OAuth redirect URL: `https://primed-api.<subdomain>.workers.dev/auth/garmin/callback`
- Push endpoint for every summary type: `https://primed-api.<subdomain>.workers.dev/garmin/push/<PUSH_KEY>`

Primed is a training tool, not a medical device.
