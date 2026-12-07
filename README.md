# swiish Python SDK

The Python SDK for `swiish`. Your asyncio app dials **out** to a swiish gateway over QUIC and receives public traffic as ordinary `(reader, writer)` streams, with no open inbound ports, no public IP and no proxy sidecar.

## Installation

```bash
pip install swiish-sdk
```

Or install from a local checkout:

```bash
pip install -e .
```

## Quick start (ASGI: FastAPI, Starlette, Litestar)

```python
import asyncio, os
from swiish_sdk import serve_asgi, get_asgi_identity

# Pass any ASGI 3.0 app (e.g. FastAPI() or Starlette())
async def app(scope, receive, send):
    identity = get_asgi_identity(scope)
    who = identity.email if identity else "world"
    body = f"hello {who}\n".encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body, "more_body": False})

async def main():
    server = await serve_asgi(
        app,
        gateway_addr="edge.swii.sh:5858",
        network_id="my-network",
        auth_token=os.environ.get("SWIISH_AUTH_TOKEN"),  # shared or swt1. token
        name="my-app",                                   # → https://my-app.swii.sh
    )
    async with server:
        await server.serve_forever()

asyncio.run(main())
```

For raw asyncio `(reader, writer)` streams, use `SwiishServer.start_server(handle_client, ...)` with `get_stream_identity(reader)` / `get_stream_proof(reader)`.

## Your own domain (automatic ACME certificate)

Point a `CNAME` for your domain at the gateway domain; the gateway issues and renews the certificate (the domain must be in the gateway's `allowed_domains`):

```python
server = await serve_asgi(app, name="my-app", tls_enabled=True, tls_sni="app.example.com")
```

## Require sign-in at the gateway (OIDC)

```python
server = await serve_asgi(
    app,
    name="my-app",
    oidc={"issuer": "https://authpole.swii.sh/organizations/acme", "client_id": "my-app"},
)
```

The gateway terminates TLS, runs the OIDC flow, and forwards authenticated requests with `X-Forwarded-User` / `X-Forwarded-Email` / … headers; the same verified identity is in `get_asgi_identity(scope)` (and `get_stream_identity(reader)`).

## Configuration

The gateway TLS certificate is verified by default (using `ca_file` if supplied, otherwise system roots).

| Argument | Env fallback | Description |
|---|---|---|
| `gateway_addr` | `SWIISH_GATEWAY` | Gateway QUIC address (required) |
| `network_id` | `SWIISH_NETWORK_ID` | Overlay network / realm (required) |
| `auth_token` | `SWIISH_AUTH_TOKEN` | Shared token or `swt1.` capability token |
| `scheme` | `SWIISH_SCHEME` | Portal scheme, default `http` |
| `name` | `SWIISH_PORTAL_NAME` | Portal name (`my-app` or FQDN) |
| `ca_file` | `SWIISH_AUTH_CA` | CA bundle for gateway TLS and asymmetric stream proofs |
| `server_name` | `SWIISH_SERVER_NAME` | Override gateway TLS server name |
| `insecure_skip_verify` | `SWIISH_INSECURE_SKIP_VERIFY` | Skip gateway TLS verification (local dev only) |
| `tls_enabled` | `SWIISH_PORTAL_TLS_ENABLED` | Request an ACME certificate |
| `tls_sni` | `SWIISH_PORTAL_SNI` | Custom public hostname |
| `oidc` | – | `{"issuer", "client_id", "client_secret", "scopes", "redirect_url", "idp"}` |

`start()` raises `ValueError` if the gateway address or network ID is missing from both arguments and environment.
