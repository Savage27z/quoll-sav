"""
Client for any service with an OpenAI-style Chat Completions endpoint:
DeepSeek, OpenAI, Gemini, OpenRouter, Groq, Mistral, Ollama, LM Studio, vLLM...

The model must support tool calls to control Quoll.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx


# Dollars per million tokens: new input, cached input, output. From DeepSeek's price list of
# December 2026. These are the peak prices; outside peak hours it charges half.
DEEPSEEK = {"deepseek-flash": (0.30, 0.006, 1.20), "deepseek-v4-pro": (1.32, 0.044, 3.96)}

# Muken (https://muken.ai) serves abliterated open-weight models in the OpenAI format.
MUKEN_BASE_URL = "https://api.muken.ai/v1"
MUKEN_DEFAULT_MODEL = "deepseek-v4-flash-abliterated"


def _deepseek_peak(now: float) -> bool:
    t = time.gmtime(now)
    return t.tm_wday < 5 and (1 <= t.tm_hour < 4 or 6 <= t.tm_hour < 10)      # its holidays aren't known here


@dataclass
class ProviderConfig:
    base_url: str = "https://api.deepseek.com"
    model: str = "deepseek-flash"
    temperature: float | None = 0.2
    max_tokens: int = 8192
    # One key per address, so a key is never sent to a different service.
    keys: dict[str, str] = field(default_factory=dict)
    # Prices the user typed in, by address and model.
    prices: dict[str, list[float]] = field(default_factory=dict)

    @property
    def is_muken(self) -> bool:
        return urlsplit(self.base_url).hostname == "api.muken.ai"

    @property
    def api_key(self) -> str:
        key = self.keys.get(self.base_url.rstrip("/"), "")
        if key:
            return key
        if self.is_muken:
            return os.environ.get("MUKEN_API_KEY", "").strip()
        return ""

    @api_key.setter
    def api_key(self, value: str):
        self.keys[self.base_url.rstrip("/")] = value

    @property
    def own_price(self) -> list[float] | None:
        return self.prices.get(f"{self.base_url.rstrip('/')} {self.model}")

    @own_price.setter
    def own_price(self, value: list[float] | None):
        name = f"{self.base_url.rstrip('/')} {self.model}"
        if value:
            self.prices[name] = value
        else:
            self.prices.pop(name, None)

    @property
    def list_price(self) -> tuple | None:
        """What Quoll knows by itself. None: no idea."""
        host = urlsplit(self.base_url).hostname or ""
        if host in ("localhost", "127.0.0.1", "::1"):
            return 0.0, 0.0, 0.0      # a model on this computer
        return DEEPSEEK.get(self.model) if host == "api.deepseek.com" else None

    @property
    def reports_cost(self) -> bool:
        """MartLLM's prices change from call to call, and each answer says what it cost."""
        return urlsplit(self.base_url).hostname == "api.martllm.com"

    def price(self, now: float | None = None) -> tuple | None:
        if self.own_price:
            return tuple(self.own_price)
        known = self.list_price
        if known and not _deepseek_peak(time.time() if now is None else now):
            return tuple(p / 2 for p in known)
        return known

    def to_public_dict(self) -> dict:
        return {"base_url": self.base_url, "model": self.model, "temperature": self.temperature,
                "max_tokens": self.max_tokens, "api_key_set": bool(self.api_key),
                "own_price": self.own_price, "list_price": self.list_price,
                "reports_cost": self.reports_cost, "muken": self.is_muken}


class ProviderError(Exception):
    """temporary: worth trying again later. too_long: the conversation doesn't fit the model."""
    def __init__(self, text: str, temporary: bool = False, too_long: bool = False):
        super().__init__(text)
        self.temporary, self.too_long = temporary, too_long


_TOO_LONG = re.compile(r"context.{0,20}(?:length|window|size|limit)|(?:prompt|input|request|messages?).{0,30}too (?:long|large)|"
                       r"too many (?:input )?tokens|maximum.{0,30}tokens|reduce the length|token limit", re.I)


class LLMClient:
    def __init__(self, config: ProviderConfig):
        self.config = config
        self._drop: set[str] = set()   # parameters this model has rejected
        self.tokens = 0                # as counted by the provider
        self.cost = 0.0                # dollars, worked out from the price list
        self.unpriced = 0              # tokens (or answers) whose cost isn't known

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self.config.api_key:
            h["Authorization"] = f"Bearer {self.config.api_key}"
        return h

    async def _call(self, method: str, path: str, payload: dict | None = None) -> dict:
        url = self.config.base_url.rstrip("/") + path
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(300, connect=15)) as client:
                resp = await client.request(method, url, headers=self._headers(), json=payload)
        except httpx.HTTPError as exc:
            raise ProviderError(f"Couldn't reach {self.config.base_url} ({type(exc).__name__}). "
                                "Check the address and your connection.", temporary=True) from exc
        if resp.status_code >= 400:
            hint = {401: "The API key was rejected. ", 402: "The account is out of credit. ",
                    404: "The address or model name wasn't found. ",
                    429: "The provider is limiting requests. Wait a moment. "}.get(resp.status_code, "")
            raise ProviderError(f"{hint}Provider said {resp.status_code}: {resp.text[:400]}",
                                temporary=resp.status_code in (408, 409, 425, 429) or resp.status_code >= 500,
                                too_long=resp.status_code == 413 or
                                resp.status_code == 400 and bool(_TOO_LONG.search(resp.text)))
        try:
            return resp.json()
        except json.JSONDecodeError as exc:
            raise ProviderError("The address answered, but not with JSON. Is the base URL right?", temporary=True) from exc

    async def models(self) -> list[str]:
        data = await self._call("GET", "/models")
        return sorted(str(m["id"]) for m in data.get("data", []) if "id" in m)

    async def chat(self, messages: list[dict], tools: list[dict] | None = None, effort: str = "") -> dict:
        """One round trip. Returns the assistant message exactly as sent, because
        some services (DeepSeek) require their reasoning field back next time."""
        for _ in range(4):
            payload: dict = {"model": self.config.model, "messages": messages}
            limit = "max_completion_tokens" if "max_tokens" in self._drop else "max_tokens"
            payload[limit] = self.config.max_tokens
            if self.config.temperature is not None and "temperature" not in self._drop:
                payload["temperature"] = self.config.temperature
            if effort and "reasoning_effort" not in self._drop:
                payload["reasoning_effort"] = effort
            if tools:
                payload["tools"] = tools
            try:
                data = await self._call("POST", "/chat/completions", payload)
                break
            except ProviderError as exc:
                rejected = next((p for p in ("max_tokens", "temperature", "reasoning_effort")
                                 if "400" in str(exc) and p in str(exc) and p not in self._drop), None)
                if not rejected:
                    raise
                self._drop.add(rejected)
        try:
            msg = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"Unexpected answer from the provider: {json.dumps(data)[:300]}", temporary=True) from exc
        self._count(data.get("usage") or {})
        return {k: v for k, v in msg.items() if v is not None or k == "content"}

    def _count(self, used: dict):
        sent, answer = int(used.get("prompt_tokens") or 0), int(used.get("completion_tokens") or 0)
        total = int(used.get("total_tokens") or sent + answer)
        self.tokens += total
        exact = used.get("cost_usd")
        if isinstance(exact, (int, float)) and 0 <= exact < 1000:
            self.cost += exact
            return
        price = self.config.price()
        if price and not any(price):
            return
        if price is None or not sent:
            self.unpriced += total or 1
            return
        cached = used.get("prompt_cache_hit_tokens")      # DeepSeek's name for it, then OpenAI's
        if cached is None:
            cached = (used.get("prompt_tokens_details") or {}).get("cached_tokens")
        cached = min(int(cached or 0), sent)
        answer = max(answer, total - sent)      # some leave their thinking out of the answer
        self.cost += ((sent - cached) * price[0] + cached * price[1] + answer * price[2]) / 1e6

    async def ping(self) -> str:
        msg = await self.chat([{"role": "user", "content": "Reply with the single word: ok"}])
        return (msg.get("content") or "").strip()[:100]
