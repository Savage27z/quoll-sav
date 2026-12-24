# Deploy Quoll on Railway

This fork runs as a single container: `python -m quoll --no-window` serves the panel on
`0.0.0.0:$PORT`, keeps the interception proxy on loopback `127.0.0.1:8081`, and stores all state on a
Railway Volume. The panel has no open access when `QUOLL_UI_TOKEN` is set.

## What is in the repo

- `Dockerfile` — Python 3.12 slim, server dependencies from `requirements-server.txt`
  (`h11`, `cryptography`, `fastapi`, `uvicorn`, `httpx`, `playwright`), Chromium installed with
  `playwright install --with-deps chromium`, no Qt/desktop packages.
- `.dockerignore` — keeps `.git`, tests, docs, virtualenvs and local certs out of the image.
- `railway.json` — Dockerfile builder, start command, `/healthz` health check.
- `requirements-server.txt` — the dependencies the headless server actually needs.

## State and the volume

Everything Quoll saves lives under `QUOLL_DATA_DIR` (default `~/.quoll-proxy` locally):

- `config.json` — settings, scope, provider (including a remembered API key if you tick that)
- `session.db` — captured traffic and saved runs
- `findings.db` — findings, evidence references and artifacts
- `intents.db` — planner tasks, intents, events and worker traces
- `certs/` — Quoll's root CA (`quoll-ca.key`, `quoll-ca.crt`) and minted leaf certificates
- `browser/` — the Chromium profile (cookies, local storage)
- `usage.json` — token/cost counters

Railway's container disk is ephemeral: **without a volume all of this is wiped on every deploy or
restart.** Mount a volume and point `QUOLL_DATA_DIR` at it.

## Step-by-step

1. **Create the service from GitHub.**
   Railway dashboard → **New Project** → **Deploy from GitHub repo** → choose
   `Savage27z/quoll-sav`, branch `main`. Railway detects `railway.json` and builds the `Dockerfile`.
   (CLI equivalent: `railway init` in a clone of the repo, then `railway up`.)

2. **Add the volume.**
   Service → **Settings** → **Volumes** → **Add Volume**, mount path `/data`.

3. **Set variables.**
   Service → **Variables** → add:

   | Variable | Value | Why |
   | --- | --- | --- |
   | `MUKEN_API_KEY` | your Muken key (`rk_live_...`) | planner/worker AI provider |
   | `QUOLL_UI_TOKEN` | a long random secret, e.g. `openssl rand -base64 36` | panel login + API bearer token |
   | `QUOLL_DATA_DIR` | `/data` | matches the volume mount path |

   Optional: `ETHERSCAN_API_KEY` (verified source lookup), `QUOLL_MODEL`, `QUOLL_BASE_URL`.
   Railway injects `PORT`; the panel listens on `0.0.0.0:$PORT` automatically. Do **not** set
   `QUOLL_UI_PORT` unless you want to override `PORT`.

4. **Deploy.** Railway rebuilds and starts the container. The health check is `GET /healthz`
   (open, returns `{"ok": true}`). Watch the deploy logs for `Interface at http://127.0.0.1:...`
   and a warning if the token is missing — if you see the warning, stop and set `QUOLL_UI_TOKEN`.

5. **Open the public domain.** Service → **Settings** → **Networking** → **Generate Domain**.
   Railway serves it over HTTPS and forwards to the container port.

6. **Log in.** Open `https://<your-domain>/` in a browser: you are redirected to `/login`. Enter the
   value of `QUOLL_UI_TOKEN`. The panel sets an HttpOnly, SameSite=Strict cookie (marked `Secure`
   behind Railway's HTTPS proxy) and loads the normal UI. Use **Sign out** at the bottom of the left
   rail to clear it.

   For scripts, call the API with a bearer token instead of a cookie:

   ```bash
   curl -s -H "Authorization: Bearer $QUOLL_UI_TOKEN" https://<your-domain>/api/status
   ```

## Auth behaviour

- When `QUOLL_UI_TOKEN` is set: every page and `/api/*` call requires the cookie from `/login` or
  `Authorization: Bearer <token>`. Unauthenticated API calls get `401`; page requests redirect to
  `/login`. Only `/login`, `/logout`, `/healthz` and `/static/*` are open.
- Comparison is constant-time (`secrets.compare_digest`). The token is never placed in a URL or
  logged; the login form POSTs it in the body.
- When `QUOLL_UI_TOKEN` is unset: local behaviour is unchanged (no login, the per-launch token still
  gates `/api/*`). Binding a non-loopback address without a token prints a loud startup warning.

## Caveats

- **The MITM proxy is not publicly reachable, by design.** It stays bound to `127.0.0.1:8081`
  inside the container and the Dockerfile exposes only the UI port. Workers talk to it in-container;
  the built-in Chromium routes through a second loopback proxy. To intercept traffic from your own
  device, run Quoll locally or deliberately forward the proxy (not recommended on a public host).
- **HTTPS is fine for the UI.** Railway terminates TLS on its public domain; the panel redirects to
  `/login` and the WebSocket upgrades to `wss://` automatically.
- **Certs persist on the volume; the browser profile does not.** `quoll-ca.crt` is reused after a
  redeploy, so installed certificates survive. Chromium's user-data-dir defaults to an ephemeral
  `${TMPDIR:-/tmp}/quoll-browser` (override with `QUOLL_BROWSER_DIR`), so it never eats the volume
  and is wiped on restart; log in to your target again in the browser after a restart. Download the
  CA from Setup → *Download certificate* when you need it.

## Running on a 500 MB Railway volume

Quoll is sized to live comfortably inside a 500 MB volume:

- `QUOLL_FLOWS_MAX_MB` (default **150 MB**, also editable in Setup → Disk) caps the traffic store.
  Past the cap the oldest flows are pruned and SQLite's `incremental_vacuum` hands the disk space
  back. Flows with a note or tag are never dropped.
- A finding's evidence outlives its flow: before a cited flow is pruned, Quoll stores a compact
  excerpt (method, URL, status, headers, first 8 KB of body) in the findings database and repoints
  the reference to `evidence:<id>`. The Setup disk line shows traffic MB / cap, browser profile MB,
  findings + intents MB and free MB.
- Chromium's profile lives under `/tmp` (off the volume) and is recreated when missing.
- When free space runs low (`QUOLL_MIN_FREE_MB`, default 40 MB), Quoll first trims the browser
  profile and stale files, then prunes old flows, and raises a banner if the disk is still full.
- Recommended Variables for a 500 MB volume: `QUOLL_DATA_DIR=/data`, `QUOLL_FLOWS_MAX_MB=150`,
  `QUOLL_UI_TOKEN=<long random>`, `MUKEN_API_KEY=<key>`. Check `/api/status` → `disk` for the live
  sizes; if you browse very heavy sites, lower `QUOLL_FLOWS_MAX_MB` to 80–100 MB.
- **Ephemeral disk wipes without a volume.** Attach the volume before pointing Quoll at real work, or
  findings/traffic/keys will disappear on the next deploy.
- **Rotating the token** invalidates existing login cookies immediately; change `QUOLL_UI_TOKEN` in
  Variables and redeploy/restart. Existing API clients must use the new bearer token.
- **API keys**: keep `MUKEN_API_KEY` in Railway variables (not in the repo, not in the UI's
  "Remember the key" field, which writes `config.json` onto the volume in plain text).

## Local Docker check

```bash
docker build -t quoll-sav .
docker run --rm -p 8001:8001 -e PORT=8001 -e QUOLL_UI_TOKEN=local-secret \
  -v quoll-data:/data quoll-sav
# open http://127.0.0.1:8001/  (login with local-secret)
```
