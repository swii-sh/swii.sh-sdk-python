from typing import Any, Callable, Optional

from swiish_sdk.asgi import get_asgi_identity, make_asgi_handler
from swiish_sdk.client import (
    RequestIdentity,
    SwiishServer,
    get_stream_identity,
    get_stream_proof,
)
from swiish_sdk.token import TokenProvider, TokenResolver, resolve_token_url


async def start_server(
    client_connected_cb: Callable,
    gateway_addr: str = "",
    network_id: str = "",
    auth_token: Optional[str] = None,
    scheme: Optional[str] = None,
    name: Optional[str] = None,
    ca_file: Optional[str] = None,
    server_name: Optional[str] = None,
    tls_enabled: Optional[bool] = None,
    tls_sni: Optional[str] = None,
    oidc: Optional[dict] = None,
    insecure_skip_verify: Optional[bool] = None,
    org: Optional[str] = None,
    domain: Optional[str] = None,
    app_key: Optional[str] = None,
    oidc_token: Optional[str] = None,
    oidc_token_file: Optional[str] = None,
    token_url: Optional[str] = None,
    token_provider: Optional[TokenProvider] = None,
    oidc_token_provider: Optional[TokenProvider] = None,
) -> SwiishServer:
    return await SwiishServer.start_server(
        client_connected_cb=client_connected_cb,
        gateway_addr=gateway_addr,
        network_id=network_id,
        auth_token=auth_token,
        scheme=scheme,
        name=name,
        ca_file=ca_file,
        server_name=server_name,
        tls_enabled=tls_enabled,
        tls_sni=tls_sni,
        oidc=oidc,
        insecure_skip_verify=insecure_skip_verify,
        org=org,
        domain=domain,
        app_key=app_key,
        oidc_token=oidc_token,
        oidc_token_file=oidc_token_file,
        token_url=token_url,
        token_provider=token_provider,
        oidc_token_provider=oidc_token_provider,
    )


async def serve_asgi(app: Callable, **kwargs: Any) -> SwiishServer:
    """Expose any ASGI 3.0 application (FastAPI, Starlette, Litestar, etc.) on swiish."""
    return await SwiishServer.start_asgi(app, **kwargs)


__all__ = [
    "RequestIdentity",
    "SwiishServer",
    "TokenProvider",
    "TokenResolver",
    "get_asgi_identity",
    "get_stream_identity",
    "get_stream_proof",
    "make_asgi_handler",
    "resolve_token_url",
    "serve_asgi",
    "start_server",
]
