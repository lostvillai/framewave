# Frame Perfect Wave

Static game in `public/` plus a tiny serverless API in `api/` for accounts and cloud saves.
No npm dependencies.

## Deploy to Vercel

1. Push this folder to a Git repo and import it in Vercel (Framework Preset: **Other**), or run `vercel` in this folder.
2. In the project: **Storage / Marketplace -> Upstash Redis -> connect**. This adds `KV_REST_API_URL` and `KV_REST_API_TOKEN` automatically.
3. Add an environment variable **`SESSION_SECRET`** (any random string, 16+ chars): `openssl rand -hex 32`.
4. Redeploy. Done.

Local dev: `vercel dev` (with the same env vars in `.env.local`, e.g. via `vercel env pull`).
Opened as a plain file or on a host without the API, the game still works as a guest with browser-only saves.

## What gets saved
Best frames per mode/FPS, cleared challenges, and all settings. It always saves in the browser; when logged in it also syncs to your account (debounced, plus "Save now"). Merging is safe: a stale device can never lower a best or un-clear a challenge.

## API
| Route | Method | Purpose |
|---|---|---|
| `/api/register` | POST `{username, password}` | create account + sign in |
| `/api/login` | POST `{username, password}` | sign in |
| `/api/logout` | POST | sign out |
| `/api/me` | GET | current user or `null` |
| `/api/save` | GET / POST | load / store save |

## Security notes
- Passwords hashed with scrypt + per-user salt; never stored in plain text.
- Session is an HMAC-signed HttpOnly, SameSite=Lax (Secure on HTTPS) cookie, 30 days.
- Rate limits on login and registration; same-origin + JSON-only checks on writes.
- Usernames are 3-20 chars (letters, numbers, underscore), case-insensitive. Passwords 8-72 chars.
- No password reset or email: a forgotten password means a new account. Add email + reset if you need that.

