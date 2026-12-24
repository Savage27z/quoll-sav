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
