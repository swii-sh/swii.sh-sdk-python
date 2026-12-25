import asyncio
import inspect
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from typing import Awaitable, Callable, Optional, Union

DEFAULT_TOKEN_EXCHANGE_URL = "https://console.swii.sh/auth/token"

TokenProvider = Callable[[], Union[str, Awaitable[str]]]


def resolve_token_url(token_url: Optional[str] = None, gateway_addr: str = "") -> str:
    explicit = (token_url or "").strip()
    if explicit:
        return explicit
    env_url = os.getenv("SWIISH_TOKEN_URL", "").strip()
    if env_url:
        return env_url
    env_console = os.getenv("SWIISH_CONSOLE_URL", "").strip()
    if env_console:
        return f"{env_console.rstrip('/')}/auth/token"

    gw = (gateway_addr or "").strip()
    if gw:
        if "://" in gw:
            gw = gw.split("://", 1)[1]
        host = gw
        if host.startswith("[") and "]" in host:
            host = host[1 : host.index("]")]
        elif ":" in host:
            host = host.rsplit(":", 1)[0]
        if host.lower().startswith("edge.") and len(host) > 5:
            return f"https://console.{host[5:]}/auth/token"
        if host:
            return f"https://{host}/auth/token"
    return DEFAULT_TOKEN_EXCHANGE_URL


class TokenResolver:
    """Resolves gateway auth tokens from static swt1., revocable swk1. AppKeys,
    federated OIDC workload JWTs (static/file/callback), or custom TokenProvider."""

    def __init__(
        self,
        gateway_addr: str = "",
        org: str = "",
        network_id: str = "",
        auth_token: str = "",
        app_key: str = "",
        oidc_token: str = "",
        oidc_token_file: str = "",
        token_url: Optional[str] = None,
        token_provider: Optional[TokenProvider] = None,
        oidc_token_provider: Optional[TokenProvider] = None,
        ca_file: Optional[str] = None,
        insecure_skip_verify: bool = False,
    ):
        self.token_url = resolve_token_url(token_url, gateway_addr)
        self.org = (org or "").strip()
        self.network_id = (network_id or "").strip()
        static_tok = (auth_token or "").strip()
        key = (app_key or "").strip()
        if not key and static_tok.startswith("swk1."):
            key = static_tok
            static_tok = ""
        self.static_token = static_tok
        self.app_key = key
        self.oidc_token = (oidc_token or "").strip()
        self.oidc_token_file = (oidc_token_file or "").strip()
        self.token_provider = token_provider
        self.oidc_token_provider = oidc_token_provider
        self.ca_file = ca_file
        self.insecure_skip_verify = bool(insecure_skip_verify)

        self._cached_token: str = ""
        self._refresh_after: float = 0.0

    def has_dynamic_credentials(self) -> bool:
        return bool(
            self.token_provider
            or self.app_key
            or self.oidc_token
            or self.oidc_token_file
            or self.oidc_token_provider
        )

    def invalidate(self) -> None:
        self._cached_token = ""
        self._refresh_after = 0.0

    async def resolve_token(self) -> str:
        if self.token_provider is not None:
            res = self.token_provider()
            if inspect.isawaitable(res):
                res = await res
            tok = (res or "").strip()
            if not tok:
                raise RuntimeError("token_provider returned an empty token")
            return tok

        if not (self.app_key or self.oidc_token or self.oidc_token_file or self.oidc_token_provider):
            return self.static_token

        now = time.time()
        if self._cached_token and now < self._refresh_after:
            return self._cached_token

        payload = {}
        if self.app_key:
            payload["grant_type"] = "app_key"
            payload["app_key"] = self.app_key
        else:
            jwt = await self._resolve_oidc_jwt()
            payload["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange"
            payload["subject_token"] = jwt
        if self.org:
            payload["org"] = self.org
        if self.network_id:
            payload["network_id"] = self.network_id

        parsed = await asyncio.to_thread(self._post_json, self.token_url, payload)
        access_token = (parsed.get("access_token") or "").strip()
        if not access_token:
            raise RuntimeError("token exchange response missing access_token")

        now = time.time()
        ttl = 300.0
        if parsed.get("expires_at"):
            ttl = float(parsed["expires_at"]) - now
        elif parsed.get("expires_in"):
            ttl = float(parsed["expires_in"])
        if ttl <= 0:
            ttl = 300.0

        refresh_delay = ttl * 0.75
        if ttl > 60.0 and (ttl - refresh_delay) < 30.0:
            refresh_delay = ttl - 30.0
        if refresh_delay < 1.0:
            refresh_delay = 1.0

        self._cached_token = access_token
        self._refresh_after = now + refresh_delay
        return access_token

    async def _resolve_oidc_jwt(self) -> str:
        if self.oidc_token_provider is not None:
            res = self.oidc_token_provider()
            if inspect.isawaitable(res):
                res = await res
            tok = (res or "").strip()
            if not tok:
                raise RuntimeError("oidc_token_provider returned an empty token")
            return tok
        if self.oidc_token_file:
            with open(self.oidc_token_file, "r", encoding="utf-8") as f:
                tok = f.read().strip()
            if not tok:
                raise RuntimeError(f"oidc_token_file {self.oidc_token_file!r} is empty")
            return tok
        if self.oidc_token:
            return self.oidc_token
        raise RuntimeError("no OIDC workload token configured")

    def _post_json(self, url: str, payload: dict) -> dict:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").lower()
        if not parsed.netloc or parsed.username or parsed.password:
            raise ValueError(f"invalid token exchange URL: {url!r}")
        if scheme == "https":
            pass
        elif scheme == "http" and hostname in ("localhost", "127.0.0.1", "::1"):
            pass
        else:
            raise ValueError(f"insecure or unsupported token exchange URL scheme: {url!r}")

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise urllib.error.HTTPError(req.full_url, code, f"redirects disabled ({msg})", headers, fp)

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        handlers = [_NoRedirectHandler()]
        if scheme == "https":
            if self.insecure_skip_verify:
                ctx = ssl._create_unverified_context()
            elif self.ca_file:
                ctx = ssl.create_default_context(cafile=self.ca_file)
            else:
                ctx = ssl.create_default_context()
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)
        max_bytes = 64 * 1024
        try:
            with opener.open(req, timeout=15) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise RuntimeError(f"token exchange response at {url} exceeded {max_bytes} bytes")
                body = raw.decode("utf-8")
                return json.loads(body)
        except urllib.error.HTTPError as e:
            err_body = e.read(4096).decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"swiish token exchange at {url} returned HTTP {e.code}: {err_body}") from e
