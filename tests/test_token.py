import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from swiish_sdk import TokenResolver, resolve_token_url


def test_resolve_token_url(monkeypatch):
    monkeypatch.delenv("SWIISH_TOKEN_URL", raising=False)
    monkeypatch.delenv("SWIISH_CONSOLE_URL", raising=False)
    assert resolve_token_url(None, "edge.swii.sh:5858") == "https://console.swii.sh/auth/token"
    assert resolve_token_url(None, "edge.acme.io:5858") == "https://console.acme.io/auth/token"
    assert resolve_token_url("https://custom.local/token", "edge.swii.sh:5858") == "https://custom.local/token"


@pytest.mark.asyncio
async def test_token_resolver_app_key_and_oidc_file(tmp_path):
    calls = {"count": 0, "last_body": None}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            calls["count"] += 1
            calls["last_body"] = body
            tok = f"swt1.exchanged-{calls['count']}"
            if body.get("grant_type") == "urn:ietf:params:oauth:grant-type:token-exchange":
                tok = f"swt1.wk-{body.get('subject_token')}"
            resp = json.dumps({
                "access_token": tok,
                "token_type": "Bearer",
                "expires_in": 3600,
                "expires_at": int(time.time()) + 3600,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        token_url = f"http://127.0.0.1:{port}/auth/token"

        # 1. AppKey passed via auth_token (auto-promoted swk1.) caches and refreshes on invalidate.
        resolver = TokenResolver(auth_token="swk1.demo", org="acme", token_url=token_url)
        tok1 = await resolver.resolve_token()
        assert tok1 == "swt1.exchanged-1"
        assert calls["last_body"]["grant_type"] == "app_key"
        assert calls["last_body"]["app_key"] == "swk1.demo"

        tok1_cached = await resolver.resolve_token()
        assert tok1_cached == "swt1.exchanged-1"
        assert calls["count"] == 1

        resolver.invalidate()
        tok2 = await resolver.resolve_token()
        assert tok2 == "swt1.exchanged-2"
        assert calls["count"] == 2

        # 2. OIDC workload token file re-reads on rotation.
        jwt_file = tmp_path / "sa-token"
        jwt_file.write_text("jwt.v1.sig\n", encoding="utf-8")
        wk_resolver = TokenResolver(org="acme", oidc_token_file=str(jwt_file), token_url=token_url)
        assert await wk_resolver.resolve_token() == "swt1.wk-jwt.v1.sig"

        jwt_file.write_text("jwt.v2.sig", encoding="utf-8")
        wk_resolver.invalidate()
        assert await wk_resolver.resolve_token() == "swt1.wk-jwt.v2.sig"
    finally:
        server.shutdown()
        server.server_close()
