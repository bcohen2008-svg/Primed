CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, garmin_user_id TEXT UNIQUE, access_enc TEXT, refresh_enc TEXT, token_expires INTEGER, refresh_expires INTEGER, device TEXT, created_at INTEGER NOT NULL, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS oauth_state (state TEXT PRIMARY KEY, verifier TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS garmin_data (user_id TEXT NOT NULL, kind TEXT NOT NULL, item_id TEXT NOT NULL, day TEXT, json TEXT NOT NULL, received_at INTEGER NOT NULL, PRIMARY KEY (user_id, kind, item_id));
CREATE INDEX IF NOT EXISTS garmin_data_day ON garmin_data(user_id, kind, day);
CREATE TABLE IF NOT EXISTS app_state (user_id TEXT NOT NULL, key TEXT NOT NULL, json TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE IF NOT EXISTS faults (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, source TEXT, code TEXT, msg TEXT, view TEXT, ua TEXT, app_version TEXT, at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS faults_at ON faults(at);

ALTER TABLE oauth_state ADD COLUMN link TEXT;
CREATE TABLE IF NOT EXISTS link_sessions (link TEXT PRIMARY KEY, session TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS config (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS push_subs (endpoint TEXT PRIMARY KEY, user_id TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at INTEGER NOT NULL, last_day TEXT);
CREATE INDEX IF NOT EXISTS push_subs_user ON push_subs(user_id);
ALTER TABLE users ADD COLUMN perms TEXT;
ALTER TABLE users ADD COLUMN email TEXT;
ALTER TABLE users ADD COLUMN email_updates INTEGER DEFAULT 0;
ALTER TABLE users ADD COLUMN email_at INTEGER;
