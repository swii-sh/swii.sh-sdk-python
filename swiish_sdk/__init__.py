from typing import Any, Callable, Optional

from swiish_sdk.asgi import get_asgi_identity, make_asgi_handler
from swiish_sdk.client import (
    RequestIdentity,
    SwiishServer,
    get_stream_identity,
    get_stream_proof,
)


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
    )


async def serve_asgi(app: Callable, **kwargs: Any) -> SwiishServer:
    """Expose any ASGI 3.0 application (FastAPI, Starlette, Litestar, etc.) on swiish."""
    return await SwiishServer.start_asgi(app, **kwargs)


__all__ = [
    "RequestIdentity",
    "SwiishServer",
    "get_asgi_identity",
    "get_stream_identity",
    "get_stream_proof",
    "make_asgi_handler",
    "serve_asgi",
    "start_server",
]
