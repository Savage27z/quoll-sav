"""Muken provider: local fake OpenAI server, key fallback, and a live smoke test when MUKEN_API_KEY is set."""
import asyncio, json, os, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from quoll.ai.providers import LLMClient, ProviderConfig, MUKEN_BASE_URL, MUKEN_DEFAULT_MODEL
from quoll.engine import Engine

results = []
def check(name, ok, extra=""):
    results.append(bool(ok)); print("PASS" if ok else "FAIL", name, "" if ok else str(extra)[:500], flush=True)

class FakeMuken(BaseHTTPRequestHandler):
    calls = []
    def log_message(self, *a): pass
    def _out(self, obj, code=200):
        b = json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path.endswith("/models"):
            self._out({"object": "list", "data": [{"id": "deepseek-v4-flash-abliterated"}, {"id": "qwen4-35b-a3b-abliterated"}]})
        else: self._out({"error": "not found"}, 404)
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        FakeMuken.calls.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": req})
        msgs = req.get("messages", [])
        tool_msgs = [m for m in msgs if m.get("role") == "tool"]
        has_tools = bool(req.get("tools"))
        if has_tools and not tool_msgs:
            msg = {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_muken_1", "type": "function",
                "function": {"name": "list_flows", "arguments": "{}"}}]}
        else:
            msg = {"role": "assistant", "content": "Done from fake Muken."}
        self._out({"choices": [{"message": msg}], "usage": {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17}})

def serve(cls):
    s = ThreadingHTTPServer(("127.0.0.1", 0), cls); s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start(); return s.server_address[1]

async def local_tests():
    port = serve(FakeMuken)
    cfg = ProviderConfig(base_url=f"http://127.0.0.1:{port}/v1", model="deepseek-v4-flash-abliterated", max_tokens=512)
    cfg.api_key = "test-key"
    client = LLMClient(cfg)
    ids = await client.models()
    check("Load models parses /v1/models", ids == ["deepseek-v4-flash-abliterated", "qwen4-35b-a3b-abliterated"], ids)

    e = Engine(proxy_port=0, data_dir=tempfile.mkdtemp())
    e.set_scope(["127.0.0.1"])
    e.provider.base_url, e.provider.model = f"http://127.0.0.1:{port}/v1", "deepseek-v4-flash-abliterated"
    e.provider.api_key = "test-key"
    e.settings["ai_delay"] = 0
    await e.start_run("operate", "check flows")
    if e.task: await e.task
    sent = FakeMuken.calls[-2]["body"] if len(FakeMuken.calls) >= 2 else {}
    recv = FakeMuken.calls[-1]["body"] if FakeMuken.calls else {}
    names = [t["function"]["name"] for t in sent.get("tools", [])]
    tool_reply = next((m for m in recv.get("messages", []) if m.get("role") == "tool"), None)
    check("agent sends tools to the Muken-shaped endpoint", "list_flows" in names and "report_finding" in names, names[:5])
    check("agent parses OpenAI-style tool_calls from the reply", tool_reply is not None and tool_reply["tool_call_id"] == "call_muken_1", tool_reply)
    check("run finishes after the tool result", any(x["type"] == "final" and "Done from fake Muken" in x.get("text", "") for x in e.logs["operate"]), list(e.logs["operate"])[-2:])
    await e.stop()

    # --- provider default, preset, and MUKEN_API_KEY fallback
    old = os.environ.get("MUKEN_API_KEY")
    os.environ["MUKEN_API_KEY"] = "env-secret-key"
    try:
        m = ProviderConfig(base_url=MUKEN_BASE_URL, model=MUKEN_DEFAULT_MODEL)
        check("Muken base URL and default model", MUKEN_BASE_URL == "https://api.muken.ai/v1" and MUKEN_DEFAULT_MODEL == "deepseek-v4-flash-abliterated")
        check("MUKEN_API_KEY is used when the UI key is empty", m.api_key == "env-secret-key" and m.to_public_dict()["api_key_set"] and m.is_muken)
        m.api_key = "typed-key"
        check("a typed key wins over the environment", m.api_key == "typed-key")
        other = ProviderConfig(base_url="https://api.deepseek.com", model="deepseek-flash")
        check("other providers never see MUKEN_API_KEY", other.api_key == "")
    finally:
        if old is None: os.environ.pop("MUKEN_API_KEY", None)
        else: os.environ["MUKEN_API_KEY"] = old

    # --- UI exposes Muken with the picked default model
    js = open(os.path.join(os.path.dirname(__file__), "..", "quoll", "web", "app.js"), encoding="utf-8").read()
    check("Setup has the Muken preset with the picked model", '["Muken", "https://api.muken.ai/v1", "deepseek-v4-flash-abliterated"]' in js)

async def live_tests():
    key = os.environ.get("MUKEN_API_KEY", "").strip()
    if not key:
        print("SKIP live Muken smoke test (MUKEN_API_KEY not set)"); return
    cfg = ProviderConfig(base_url=MUKEN_BASE_URL, model=MUKEN_DEFAULT_MODEL, max_tokens=1024)
    client = LLMClient(cfg)
    ids = await client.models()
    check("live: /v1/models lists deepseek-v4-flash-abliterated", "deepseek-v4-flash-abliterated" in ids, ids[:20])
    raw = await client.chat([{"role": "user", "content": "Reply with the single word: pong"}])
    text = (raw.get("content") or "") + (raw.get("reasoning") or "")
    check("live: raw completion succeeds with the picked model", bool(text.strip()), raw)
    tools = [{"type": "function", "function": {"name": "get_status", "description": "Return the bench status. You must call this tool whenever asked.",
              "parameters": {"type": "object", "properties": {}, "required": []}}}]
    msg = await client.chat([{"role": "user", "content": "Call the get_status tool now. Do not answer in text, just call the tool."}], tools=tools)
    calls = msg.get("tool_calls") or []
    check("live: tool-calling turn returns an OpenAI-style tool_calls entry", bool(calls) and calls[0]["function"]["name"] == "get_status", msg)

async def main():
    await local_tests()
    await live_tests()
    print(f"\n{sum(results)}/{len(results)} passed"); return all(results)

sys.exit(0 if asyncio.run(main()) else 1)
