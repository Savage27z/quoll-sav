# Changes in this fork (Phase 1)

Phase 1 adds the Muken uncensored provider, a durable Findings workbench, and read-only contract-address mode. Existing guardrails (scope prompts, non-GET/delete/pay prompts, masking and the "Don't ask me" switch) are unchanged.

## Muken provider
- `quoll/ai/providers.py`: Muken base URL `https://api.muken.ai/v1`, default model `deepseek-v4-flash-abliterated`, `MUKEN_API_KEY` env fallback when the UI key is empty, and `muken` flag in public provider status.
- `quoll/web/app.js`: Setup preset for Muken (with the picked default model) and env-key placeholder hint.
- `tests/test_muken.py`: fake OpenAI-compatible server tests for model loading, tools/tool_calls round-trip, env key fallback, plus live smoke tests when `MUKEN_API_KEY` is set.

## Findings page and store
- `quoll/findings.py` (new): SQLite store (`findings.db`) with findings (severity/status enum, target, category, markdown steps, impact, evidence_refs, timestamps) and chain-call artifacts; Markdown/JSON export.
- `quoll/server.py`: `/api/findings` list/create, `/api/findings/{id}` get/update/delete, Markdown/JSON export of one or all, and `/api/artifacts` endpoints.
- `quoll/ai/tools.py`: `report_finding` tool, with evidence validation limited to captured in-scope flows, chain artifacts, or the run transcript.
- `quoll/web/index.html`, `style.css`, `app.js`: Findings tab with severity chips, filters, sort, detail pane with numbered steps/impact/evidence links, edit/create form, and Markdown/JSON export buttons.
- `tests/test_findings.py`: store and artifact round-trip, API endpoints, export formats, and report_finding from an AI run including invalid-evidence refusal.

## Contract-address mode (read-only)
- `quoll/chains.py` (new): JSON-RPC client, pure-Python keccak-256, ABI encode/decode for view calls, Sourcify v2 then Etherscan v2 source/ABI lookup, Solana account lookup.
- `quoll/engine.py`: persistent chain targets (`chain_id`, `rpc_url`, `address`, `label`) in config.json, in-scope target check, evidence descriptions.
- `quoll/ai/tools.py`: `chain_get_code`, `chain_get_source`, `chain_list_abi`, `chain_call`, `chain_get_storage`, `chain_get_balance`, `solana_get_account`. All require an in-scope chain target and store call parameters + response as artifacts.
- `quoll/server.py`: `/api/chains` list/add/delete and `/api/contracts/inspect`.
- `quoll/web/*`: Contracts tab to paste chain id + RPC + address, inspect bytecode size / verified source / function list, and browse chain-call artifacts tied to findings.
- `tests/test_chains.py`: ABI vectors, chain target scope enforcement, all read-only tools against a local fake RPC/Solana server, Sourcify/Etherscan ordering and artifact storage.

## Notes
- No API keys are stored in the repo. Keys come from env (`MUKEN_API_KEY`, optional `ETHERSCAN_API_KEY`) or `~/.quoll-proxy/config.json` when "Remember the key" is on.
- Existing tests and their meaning are unchanged.

# Changes in this fork (Phase 2)

Phase 2 turns Quoll into an ARTEX-shaped planner + worker engine on top of the Phase 1 stores. Existing guardrails (host scope prompts, delete/pay prompts, masking and the "Don't ask me" switch) are unchanged.

## Intent store and queue
- `quoll/intents.py` (new): SQLite store (`intents.db`, WAL) with `tasks`, `intents`, append-only `intent_events` and `worker_traces` tables.
- Intents carry title, objective, targets, tool allowlist, parent intent, created_by, max steps/tokens/seconds, tries, lease owner + expiry, result summary, evidence refs and per-intent steps/tokens/cost.
- `claim_next(worker_id)` is atomic (`BEGIN IMMEDIATE`) across threads/processes, lease-based, and fair (fewer tries first, then creation order). Expired leases are reaped and requeued up to 3 tries, then failed.
- `reap_expired`, `renew_lease`, `record_spend`, `finish_intent`, event log, and keyword trace search over worker steps.

## Planner loop
- `quoll/engine.py`: the default provider is now Muken (`deepseek-v4-flash-abliterated`, key from `MUKEN_API_KEY` or Setup); `quoll/orchestrator.py` (new): one planner per task using the configured provider (Muken by default) and OpenAI-style tool calls (`create_intent`, `list_intents`, `list_findings`, `list_artifacts`, `search_worker_traces`, `finish_planning`).
- Event-driven: findings and artifact writes wake the planner through a findings-store write hook; worker completions also wake it.
- Capped: max intents per task, max frontier, max planner turns, and consecutive no-op turns (default 3) after which the planner stops instead of spinning. Every intent target is checked against host scope or chain targets at dispatch; out-of-scope intents are refused and logged.

## Worker pool, budgets and shared memory
- Worker pool (default 2, hard max 8). Concurrency model: one browser-capable worker (`w1`) plus N-1 HTTP-only workers, because Quoll drives one browser session/page for the UI; the gate keeps two workers from fighting over that tab while HTTP workers run concurrently.
- Workers claim intents with leases, run the standard tool-call loop against intent-scoped tools (`send_request`, `resend_flow` subset, read tools, chain reads, `report_finding`, `write_artifact`, `search_worker_traces`, `get_worker_trace`, browser tools for `w1`), and write back to the shared findings/evidence store. Worker executions go through the existing scope/approval/masking dispatcher.
- Budgets: per-intent step/token/time budget, per-task cost/token/time/intents/frontier budget, spend recorded per intent and per task; hitting a budget stops the task (status `budget`) and open intents; the stale-lease reaper runs both inside `claim_next` and on a background timer.
- New tools: `write_artifact`, `search_worker_traces`, `get_worker_trace`. Trace search covers stored steps and artifacts so work by one worker is reusable by others.
- `quoll/ai/tools.py`: worker toolsets (`worker`, `worker_browser`) and handlers. `quoll/findings.py`: write hook and artifact search. `quoll/engine.py`: orchestrator lifecycle, status `task`, worker log channel.

## UI and API
- `quoll/web/*`: Runs tab with task form (goal, workers, max intents/frontier, cost/token/time budgets), task card with budget bars and Stop, worker pool chips, frontier and finished intents with cost/steps, intent detail with events, and evidence/finding links that jump to the existing flows/artifacts/findings views.
- `quoll/server.py`: `GET/POST /api/tasks`, `GET /api/tasks/{id}`, `POST /api/tasks/{id}/stop`, `GET /api/intents`, `GET /api/intents/{id}`.

## Tests and smoke
- `tests/test_orchestrator.py`: atomic claim under threads, lease expiry/reclaim and max tries, fair queue, budget stop, per-intent step budget, planner no-op cap, scope refusal at dispatch, worker trace search, and a full local fake-model end-to-end run (planner dispatch -> worker claim -> finding -> planner re-plan), plus API, guard and UI-hook checks.
- `tests/smoke_phase2.py`: headless Quoll over HTTP on 127.0.0.1 with a local fake model and target, then a headless Chromium check of the Runs panel.
- `tests/smoke_muken_planner.py`: small live Muken smoke, skipped unless `MUKEN_API_KEY` is set.

## Notes
- No API keys are stored in the repo. Existing tests and their meaning are unchanged.

# Changes in this fork (Phase 3: Railway / Docker deployment)

- `Dockerfile` + `.dockerignore` + `requirements-server.txt`: Python 3.12 slim image with the headless
  server dependencies and Chromium (`playwright install --with-deps chromium`), caches cleaned, runs
  `python -m quoll --no-window`. No Qt/pywebview packages.
- `quoll/__main__.py`: UI bind address/port from `QUOLL_UI_HOST` / `QUOLL_UI_PORT` (falling back to
  Railway's `PORT`, which also implies `0.0.0.0`), default still `127.0.0.1:8001`. Data directory from
  `QUOLL_DATA_DIR` (default `~/.quoll-proxy`). The proxy listener refuses non-loopback hosts unless
  `QUOLL_ALLOW_PUBLIC_PROXY=1`. Loud warning when binding publicly without a UI token.
- `quoll/server.py`: optional `QUOLL_UI_TOKEN` gate. Login page at `/login` sets an HttpOnly,
  SameSite=Strict (Secure behind HTTPS) cookie; API accepts the cookie or `Authorization: Bearer`;
  constant-time compares; `/api/*` returns 401 and pages redirect to `/login` when unauthenticated;
  open paths are `/login`, `/logout`, `/healthz` and `/static/*`. Added `POST /logout`, `GET /healthz`,
  public-host support via `QUOLL_PUBLIC_HOST`/`RAILWAY_PUBLIC_DOMAIN`, and `form-action 'self'`.
  Unset token keeps the old local behaviour.
- `quoll/web/app.js`, `quoll/web/index.html`: WebSocket uses `wss://` on HTTPS; optional Sign out form.
- `quoll/browser.py`: runs headless when there is no DISPLAY, and adds `--no-sandbox` /
  `--disable-dev-shm-usage` when running as root in a container.
- `railway.json`, `DEPLOY.md`: Dockerfile build, start command, `/healthz` health check, volume and
  env steps, caveats.
- `tests/test_deploy.py`: auth redirects/401, login/wrong token, cookie flags, bearer API, static
  assets, logout, unset-token compatibility, env binding defaults, data-dir state, subprocess boot on
  `$PORT`, loopback-only proxy refusal.

# Changes in this fork (Phase 4: fits a 500 MB volume)

- `quoll/store.py`: configurable traffic cap (default 150 MB, `QUOLL_FLOWS_MAX_MB` / Setup
  `flows_max_mb`). On write and once on startup over the cap, the oldest flows are dropped and
  `PRAGMA incremental_vacuum` + WAL checkpoint return the space to the filesystem. `PRAGMA page_size`
  4096 and `auto_vacuum=INCREMENTAL` are set when the file is opened. Noted/tagged flows are never
  dropped; flows cited by findings are archived first. Prunes are logged (stdout + `pruned_log` in
  `/api/status`). Low disk pressure calls the relief callback (caches first), then halves the store,
  then raises an error naming free MB, store size and cap.
- `quoll/findings.py`: new `evidence` table keeps a compact excerpt of pruned flows (method, URL,
  status, request/response headers, first 8 KB of each body); `archive_flow` repoints
  `flow:<id>` references to `evidence:<id>`; orphan excerpts are cleaned when findings change.
- `quoll/engine.py`: browser user-data-dir defaults to `${TMPDIR:-/tmp}/quoll-browser` unless
  `QUOLL_BROWSER_DIR` is set; `QUOLL_FLOWS_MAX_MB` and `QUOLL_MIN_FREE_MB` (default 40 MB) env
  defaults; `_trim_caches` clears browser caches / legacy `data/browser` / stale files first;
  `status()["disk"]` reports flows MB / cap, browser MB, findings+intents MB, free MB, pressure
  message and last prune.
- `quoll/browser.py`: creates the profile directory before launch, so a wiped ephemeral dir works.
- `quoll/server.py`: `flows_max_mb` in `/api/settings` (trims immediately), `GET /api/evidence/{id}`.
- `quoll/ai/tools.py`: `evidence:<id>` accepted as evidence for findings.
- `quoll/web/*`: Setup disk line + cap field, top disk-pressure banner, archived-evidence labels and
  excerpt popover.
- `tests/test_disk.py` (new): 2 MB cap stays under cap while findings keep their archived evidence,
  noted/tagged flows survive, file actually shrinks, startup trim, pressure cache-first relief and
  banner numbers, env defaults, browser profile off the volume and recreation after a wipe.
- `DEPLOY.md`: "Running on a 500 MB Railway volume" section.
