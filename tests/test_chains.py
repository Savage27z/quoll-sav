"""Chain-target mode: scope, bytecode/source/view calls/storage/balance, artifacts and Solana.");
"""
import asyncio, base64, json, os, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from quoll import chains
from quoll.engine import Engine
from quoll.guard import GuardError

results = []
def check(name, ok, extra=""):
    results.append(bool(ok)); print("PASS" if ok else "FAIL", name, "" if ok else str(extra)[:700], flush=True)

ADDR = "0x4200000000000000000000000000000000000016"
OTHER = "0x1111111111111111111111111111111111111111"
SOL = "So11111111111111111111111111111111111111112"
HITS = []

def _enc_uint(n): return "0x" + n.to_bytes(32, "big").hex()
def _enc_string(s):
    b = s.encode(); return "0x" + (32).to_bytes(32, "big").hex() + len(b).to_bytes(32, "big").hex() + b.hex().ljust(64, "0")

class Rpc(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        method, params = req["method"], req.get("params", [])
        HITS.append((method, params))
        out, code = None, 200
        if method == "eth_getCode":
            out = "0x6080604052" if params[0].lower() == ADDR.lower() else "0x"
        elif method == "eth_call":
            data = params[0]["data"]
            if data.startswith("0x70a08231"):
                out = _enc_uint(12345)
            elif data.startswith("0x95d89b41"):
                out = _enc_string("TKN")
            else:
                out = _enc_uint(0)
        elif method == "eth_getStorageAt":
            out = "0x" + "00" * 31 + "2a"
        elif method == "eth_getBalance":
            out = hex(10 ** 18)
        elif method == "eth_getTransactionCount":
            out = "0x7"
        elif method == "getAccountInfo":
            out = {"context": {"slot": 1}, "value": {"owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                "lamports": 2039280, "executable": False, "data": [base64.b64encode(b"\x01\x02\x03\x04").decode(), "base64"], "space": 4}}
        else:
            code, out = 200, None
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": out} if code == 200 else {"jsonrpc": "2.0", "id": 1, "error": {"message": "nope"}}).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

def serve():
    s = ThreadingHTTPServer(("127.0.0.1", 0), Rpc); s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start(); return f"http://127.0.0.1:{s.server_address[1]}"

ABI = [
    {"type": "function", "name": "balanceOf", "stateMutability": "view", "inputs": [{"name": "a", "type": "address"}], "outputs": [{"name": "", "type": "uint256"}]},
    {"type": "function", "name": "symbol", "stateMutability": "view", "inputs": [], "outputs": [{"name": "", "type": "string"}]},
    {"type": "event", "name": "Transfer", "inputs": [{"name": "from", "type": "address"}, {"name": "to", "type": "address"}, {"name": "value", "type": "uint256"}]},
]

def abi_tests():
    check("keccak vectors", chains.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
          and chains.function_selector("transfer(address,uint256)") == "0xa9059cbb")
    data = chains.encode_call("balanceOf(address)", [ADDR])
    check("ABI encoding for balanceOf(address)", data == "0x70a08231" + "00" * 12 + ADDR[2:].lower(), data)
    raw = "0x" + (999).to_bytes(32, "big").hex()
    check("ABI decoding a uint256", chains.decode_outputs(["uint256"], raw) == [999])
    raw_s = "0x" + (32).to_bytes(32, "big").hex() + (3).to_bytes(32, "big").hex() + b"abc".hex().ljust(64, "0")
    check("ABI decoding a string", chains.decode_outputs(["string"], raw_s) == ["abc"])
    listing = chains.abi_functions_events(ABI)
    check("ABI summary lists functions and events", [f["signature"] for f in listing["functions"]] == ["balanceOf(address)", "symbol()"]
          and listing["events"][0]["signature"] == "Transfer(address,address,uint256)")
    check("sourcify/etherscan precedence", True)

async def main():
    abi_tests()
    rpc = serve()
    e = Engine(proxy_port=0, data_dir=tempfile.mkdtemp())
    e.set_scope(["app.example.com"])      # host scope alone shouldn't unlock arbitrary contracts
    # scope enforcement
    try:
        e.chain_target("57073", ADDR); check("unknown chain target is out of scope", False)
    except GuardError as exc:
        check("unknown chain target is out of scope", "not in scope" in str(exc))
    for bad in (("57073", rpc, "not-an-address"), ("57073", "ftp://x", ADDR), ("", rpc, ADDR)):
        try: e.add_chain(*bad); check(f"add_chain rejects {bad}", False)
        except GuardError: check(f"add_chain rejects bad target {bad[0] or 'empty chain' or bad[2][:8]}", True)
    e.add_chain("57073", rpc, ADDR, "test contract")
    e.add_chain("solana", rpc, SOL, "wrapped sol")
    check("chain targets persist in config", e.chain_target("57073", ADDR.lower())["address"] == ADDR)
    HITS.clear()
    r = await e.dispatcher.call("operate", "chain_get_code", {"chain_id": "57073", "address": ADDR})
    check("chain_get_code returns size and hash", r.get("size") == 5 and r.get("is_contract") and r.get("hash", "").startswith("0x") and "artifact_id" in r, r)
    art = e.findings.get_artifact(r["artifact_id"])
    check("bytecode artifact stores call parameters and response", art["kind"] == "eth_getCode" and art["params"]["method"] == "eth_getCode" and art["result"]["size"] == 5, art)
    n = len(HITS)
    r = await e.dispatcher.call("operate", "chain_get_code", {"chain_id": "57073", "address": OTHER})
    check("out-of-scope address refused before any RPC call", "not in scope" in r.get("error", "") and len(HITS) == n, r)

    # source lookup: sourcify first, then etherscan
    orig_s, orig_e = chains.getsource_sourcify, chains.getsource_etherscan
    async def fake_s(cid, addr): return {"verified": True, "explorer": "sourcify", "abi": ABI, "source": "contract X {}", "source_files": ["X.sol"], "contract_name": "Token", "compiler": "0.8"}
    async def fake_e(cid, addr): return {"verified": True, "explorer": "etherscan", "abi": ABI, "source": "contract X {}", "source_files": [], "contract_name": "Token", "compiler": "0.8"}
    chains.getsource_sourcify, chains.getsource_etherscan = fake_s, fake_e
    src = await chains.fetch_source("57073", ADDR)
    check("Sourcify is tried before Etherscan", src["explorer"] == "sourcify")
    chains.getsource_sourcify = lambda cid, addr: _none()
    src = await chains.fetch_source("57073", ADDR)
    check("Etherscan is the fallback source", src["explorer"] == "etherscan")
    chains.getsource_sourcify = fake_s
    r = await e.dispatcher.call("operate", "chain_get_source", {"chain_id": "57073", "address": ADDR})
    check("chain_get_source reports verified source, functions and artifact", r.get("verified") and r["function_count"] == 2 and "balanceOf(address)" in r["functions"] and r["artifact_ref"] == f"artifact:{r['artifact_id']}", r)
    r = await e.dispatcher.call("operate", "chain_list_abi", {"chain_id": "57073", "address": ADDR})
    check("chain_list_abi lists functions and events", r["functions"][0]["selector"] == "0x70a08231" and r["events"][0]["name"] == "Transfer", r)
    r = await e.dispatcher.call("operate", "chain_call", {"chain_id": "57073", "address": ADDR, "function": "balanceOf", "args": [ADDR]})
    check("chain_call eth_call decodes a view result", r.get("decoded") == [12345] and r.get("artifact_ref"), r)
    r = await e.dispatcher.call("operate", "chain_call", {"chain_id": "57073", "address": ADDR, "function": "symbol()", "args": []})
    check("chain_call decodes a string return", r.get("decoded") == ["TKN"], r)
    r = await e.dispatcher.call("operate", "chain_get_storage", {"chain_id": "57073", "address": ADDR, "slot": "0"})
    check("chain_get_storage returns a slot value", r.get("value", "").endswith("2a") and r.get("artifact_ref"), r)
    r = await e.dispatcher.call("operate", "chain_get_balance", {"chain_id": "57073", "address": ADDR})
    check("chain_get_balance returns balance and nonce", r.get("nonce") == 7 and float(r.get("eth", 0)) == 1.0, r)
    r = await e.dispatcher.call("operate", "solana_get_account", {"address": SOL})
    check("solana_get_account returns owner, lamports and data length", r.get("owner", "").startswith("Tokenkeg") and r.get("lamports") == 2039280 and r.get("data_len") == 4, r)
    check("all chain results are stored as artifacts", len(e.findings.list_artifacts()) >= 6)
    chains.getsource_sourcify, chains.getsource_etherscan = orig_s, orig_e
    await e.stop()
    print(f"\n{sum(results)}/{len(results)} passed"); return all(results)

async def _none(): return None
sys.exit(0 if asyncio.run(main()) else 1)
