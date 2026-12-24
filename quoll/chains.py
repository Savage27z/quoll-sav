"""Read-only smart-contract and chain helpers: JSON-RPC, ABI encoding, verified source lookup."""
from __future__ import annotations

import asyncio
import json
import os
import re
from urllib.parse import urlsplit

import httpx

# --- keccak-256 (Ethereum's hash; hashlib's sha3_256 uses different padding) --------------
_MASK = (1 << 64) - 1
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_RHO = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rotl(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _MASK if n else v


def _keccak_f(a: list[int]):
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        for x in range(5):
            d = c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1)
            for y in range(5):
                a[x + 5 * y] ^= d
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(a[x + 5 * y], _RHO[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= _RC[rnd]


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0x00)
    padded[-1] |= 0x80
    state = [0] * 25
    for start in range(0, len(padded), rate):
        block = padded[start:start + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(state)
    out = b"".join(state[i].to_bytes(8, "little") for i in range(4))
    return out[:32]


# --- ABI helpers -------------------------------------------------------------------------
def _is_dynamic(t: str) -> bool:
    return t in ("string", "bytes") or t.endswith("[]") or (t.startswith("(") and "," in t)


def _pad32(b: bytes) -> bytes:
    rem = len(b) % 32
    return b + (b"\x00" * ((32 - rem) % 32))


def _encode_type(t: str, v) -> tuple[bool, bytes]:
    t = t.strip()
    if t.startswith("(") and t.endswith(")"):
        inner = _split_types(t[1:-1])
        dyn = any(_is_dynamic(x) for x in inner)
        vals = list(v) if isinstance(v, (list, tuple)) else [v]
        return dyn, _encode_tuple(inner, vals)
    if t.endswith("[]"):
        inner = t[:-2]
        arr = list(v or [])
        if _is_dynamic(inner) or strong_array(inner):
            pass
        bodies = []
        dyn_elem = _is_dynamic(inner)
        if dyn_elem:
            raise ValueError("arrays of dynamic types are not supported yet")
        for item in arr:
            _, enc = _encode_type(inner, item)
            bodies.append(enc)
        return True, len(arr).to_bytes(32, "big") + b"".join(bodies)
    m = re.fullmatch(r"bytes(\d+)", t)
    if m:
        n = int(m.group(1))
        b = bytes.fromhex(v[2:] if isinstance(v, str) and v.startswith("0x") else str(v or ""))
        if len(b) > n:
            raise ValueError("bytes value too long")
        return False, b.ljust(32, b"\x00")
    if t == "address":
        s = str(v or "")
        if s.startswith("0x"):
            s = s[2:]
        if not re.fullmatch(r"[0-9a-fA-F]{40}", s):
            raise ValueError(f"invalid address argument: {v!r}")
        return False, bytes(12) + bytes.fromhex(s)
    if t == "bool":
        return False, (1 if v else 0).to_bytes(32, "big")
    if t == "bytes":
        b = bytes.fromhex(v[2:] if isinstance(v, str) and v.startswith("0x") else str(v or ""))
        return True, len(b).to_bytes(32, "big") + _pad32(b)
    if t == "string":
        b = str(v).encode("utf-8")
        return True, len(b).to_bytes(32, "big") + _pad32(b)
    if re.fullmatch(r"u?int\d*", t):
        bits = int(t.replace("uint", "").replace("int", "") or 256)
        n = int(v)
        if n < 0:
            n = (1 << bits) + n
        return False, (n % (1 << 256)).to_bytes(32, "big")
    if re.fullmatch(r"u?fixed\d*x\d*", t):
        return False, int(v).to_bytes(32, "big")
    raise ValueError(f"unsupported Solidity type: {t}")


def strong_array(t: str) -> bool:
    return t.endswith("[]")


def _split_types(s: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _encode_tuple(types: list[str], values: list) -> bytes:
    heads, tail = [], b""
    head_len = 32 * len(types)
    for t, v in zip(types, values):
        dyn, body = _encode_type(t, v)
        if dyn:
            heads.append((head_len + len(tail)).to_bytes(32, "big"))
            tail += body
        else:
            heads.append(body)
    return b"".join(heads) + tail


def parse_signature(sig: str) -> tuple[str, list[str]]:
    sig = sig.strip()
    m = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*\((.*)\)", sig)
    if not m:
        return sig, []
    return m.group(1), _split_types(m.group(2)) if m.group(2).strip() else []


def function_selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode()).hex()[:8]


def encode_call(signature: str, args: list | None = None) -> str:
    _, types = parse_signature(signature)
    args = list(args or [])
    if len(types) != len(args):
        raise ValueError(f"{signature} takes {len(types)} argument(s), got {len(args)}")
    data = keccak256(signature.encode())[:4] + _encode_tuple(types, args)
    return "0x" + data.hex()


def _decode_type(t: str, data: bytes, idx: int):
    word = data[idx * 32:(idx + 1) * 32]
    if t == "address":
        return "0x" + word[12:].hex(), idx + 1
    if t == "bool":
        return bool(int.from_bytes(word, "big")), idx + 1
    if t == "string":
        off = int.from_bytes(word, "big")
        ln = int.from_bytes(data[off:off + 32], "big")
        return data[off + 32:off + 32 + ln].decode("utf-8", "replace"), idx + 1
    if t == "bytes":
        off = int.from_bytes(word, "big")
        ln = int.from_bytes(data[off:off + 32], "big")
        return "0x" + data[off + 32:off + 32 + ln].hex(), idx + 1
    m = re.fullmatch(r"bytes(\d+)", t)
    if m:
        return "0x" + word[:int(m.group(1))].hex(), idx + 1
    if re.fullmatch(r"u?int\d*", t):
        n = int.from_bytes(word, "big")
        bits = int(t.replace("uint", "").replace("int", "") or 256)
        if t.startswith("int") and n >= (1 << (bits - 1)):
            n -= 1 << bits
        return n, idx + 1
    if t.endswith("[]"):
        inner = t[:-2]
        off = int.from_bytes(word, "big")
        ln = int.from_bytes(data[off:off + 32], "big")
        vals = []
        base = off + 32
        # dynamic arrays of static types: elements are packed 32 bytes each
        for i in range(ln):
            if _is_dynamic(inner):
                v, _ = _decode_type(inner, data[base:], i)
            else:
                v, _ = _decode_type(inner, data[base + i * 32:base + (i + 1) * 32], 0)
            vals.append(v)
        return vals, idx + 1
    return "0x" + word.hex(), idx + 1


def decode_outputs(types: list[str], raw: str) -> list:
    if not raw or raw in ("0x", "0x0"):
        return []
    data = bytes.fromhex(raw[2:] if raw.startswith("0x") else raw)
    out, idx = [], 0
    for t in types:
        val, idx = _decode_type(t, data, idx)
        out.append(val)
    return out


# --- RPC ---------------------------------------------------------------------------------
class RpcError(Exception):
    pass


async def rpc_call(rpc_url: str, method: str, params: list, timeout: float = 20.0):
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    try:
        async with httpx.AsyncClient(timeout=timeout) as c:
            resp = await c.post(rpc_url, json=payload)
    except httpx.HTTPError as exc:
        raise RpcError(f"couldn't reach {rpc_url} ({type(exc).__name__})") from exc
    if resp.status_code >= 400:
        raise RpcError(f"RPC answered HTTP {resp.status_code}: {resp.text[:200]}")
    try:
        data = resp.json()
    except ValueError as exc:
        raise RpcError("RPC answered with something other than JSON") from exc
    if data.get("error"):
        err = data["error"]
        raise RpcError(err.get("message", str(err)) if isinstance(err, dict) else str(err))
    return data.get("result")


async def get_code(rpc_url: str, address: str) -> dict:
    code = await rpc_call(rpc_url, "eth_getCode", [address, "latest"])
    raw = bytes.fromhex((code or "0x")[2:]) if code and code != "0x" else b""
    return {"bytecode": code or "0x", "size": len(raw), "hash": "0x" + keccak256(raw).hex(),
            "is_contract": len(raw) > 0}


async def getsource_sourcify(chain_id: str, address: str) -> dict | None:
    url = (f"https://sourcify.dev/server/v2/contract/{chain_id}/{address}"
           "?fields=abi,sources,metadata,compilation")
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as c:
            r = await c.get(url)
    except httpx.HTTPError:
        return None
    if r.status_code != 200:
        return None
    try:
        data = r.json()
    except ValueError:
        return None
    abi = data.get("abi") or []
    if not abi:
        return None
    sources = data.get("sources") or {}
    files = list(sources.keys()) if isinstance(sources, dict) else []
    source_text = ""
    if files:
        first = sources[files[0]]
        source_text = first if isinstance(first, str) else str(first.get("content", ""))
    comp = data.get("compilation") or {}
    return {"verified": True, "explorer": "sourcify", "match": data.get("match") or "full_match", "abi": abi,
            "contract_name": comp.get("name") or (comp.get("fullyQualifiedName") or "").split(":")[-1],
            "source_files": files, "source": source_text[:400_000],
            "compiler": comp.get("compilerVersion") or comp.get("compiler") or ""}


async def getsource_etherscan(chain_id: str, address: str, api_key: str | None = None) -> dict | None:
    api_key = api_key or os.environ.get("ETHERSCAN_API_KEY", "").strip()
    if not api_key:
        return None
    params = {"chainid": str(chain_id), "module": "contract", "action": "getsourcecode",
              "address": address, "apikey": api_key}
    try:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.get("https://api.etherscan.io/v2/api", params=params)
        data = r.json()
    except (httpx.HTTPError, ValueError):
        return None
    if str(data.get("status")) != "1" or not data.get("result"):
        return None
    item = data["result"][0] if isinstance(data["result"], list) else {}
    raw_abi = item.get("ABI") or ""
    if not raw_abi or "not verified" in raw_abi.lower():
        return None
    try:
        abi = json.loads(raw_abi)
    except ValueError:
        abi = []
    return {"verified": True, "explorer": "etherscan", "match": "full_match", "abi": abi,
            "contract_name": item.get("ContractName") or "", "source": (item.get("SourceCode") or "")[:400_000],
            "source_files": [], "compiler": item.get("CompilerVersion") or "", "proxy": item.get("Proxy") == "1",
            "implementation": item.get("Implementation") or ""}


async def fetch_source(chain_id: str, address: str) -> dict:
    found = await getsource_sourcify(chain_id, address)
    if not found:
        found = await getsource_etherscan(chain_id, address)
    if found:
        return found
    return {"verified": False, "explorer": None, "abi": [], "contract_name": "", "source": "",
            "source_files": [], "compiler": "", "note": "not found on Sourcify or Etherscan"}


def abi_functions_events(abi: list) -> dict:
    funcs, events = [], []
    for item in abi or []:
        if not isinstance(item, dict):
            continue
        typ = item.get("type")
        ins = item.get("inputs") or []
        sig = f"{item.get('name', '')}(" + ",".join(str(i.get("type", "")) for i in ins) + ")"
        if typ == "function":
            funcs.append({"name": item.get("name"), "signature": sig,
                          "selector": function_selector(sig) if item.get("name") else "",
                          "stateMutability": item.get("stateMutability", ""),
                          "inputs": [{"name": i.get("name", ""), "type": i.get("type", "")} for i in ins],
                          "outputs": [{"name": o.get("name", ""), "type": o.get("type", "")} for o in (item.get("outputs") or [])]})
        elif typ == "event":
            events.append({"name": item.get("name"), "signature": sig,
                           "anonymous": bool(item.get("anonymous")),
                           "inputs": [{"name": i.get("name", ""), "type": i.get("type", "")} for i in ins]})
    return {"functions": funcs, "events": events}


def find_function(abi: list, name_or_sig: str) -> dict | None:
    for f in abi_functions_events(abi)["functions"]:
        if f["name"] == name_or_sig or f["signature"] == name_or_sig:
            return f
    return None


# --- Solana helpers ----------------------------------------------------------------------
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        if ch not in _B58:
            raise ValueError("not a base58 address")
        n = n * 58 + _B58.index(ch)
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + n.to_bytes((n.bit_length() + 7) // 8, "big")


def is_solana_address(s: str) -> bool:
    try:
        return 32 <= len(b58decode(s)) <= 64
    except ValueError:
        return False


async def solana_account(rpc_url: str, address: str) -> dict:
    if not is_solana_address(address):
        raise ValueError("address is not a valid Solana public key")
    res = await rpc_call(rpc_url, "getAccountInfo", [address, {"encoding": "base64"}])
    if not res or not res.get("value"):
        return {"exists": False, "address": address}
    val = res["value"]
    data = (val.get("data") or [""])[0] if isinstance(val.get("data"), list) else val.get("data", "")
    raw = ""
    try:
        import base64
        raw = base64.b64decode(data).hex()
    except Exception:
        raw = ""
    return {"exists": True, "address": address, "owner": val.get("owner"), "lamports": val.get("lamports"),
            "executable": val.get("executable"), "data_len": len(bytes.fromhex(raw)) if raw else 0,
            "data_hex": raw[:2000], "space": val.get("space")}
