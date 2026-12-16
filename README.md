# swiish Python SDK

[![PyPI](https://img.shields.io/pypi/v/swiish-sdk?style=flat-square&labelColor=0b0e14)](https://pypi.org/project/swiish-sdk/)
[![Website](https://img.shields.io/badge/website-swii.sh-38bdf8?style=flat-square&labelColor=0b0e14)](https://swii.sh/sdk/python/)
[![Docs](https://img.shields.io/badge/docs-swii.sh%2Fdocs-34d399?style=flat-square&labelColor=0b0e14)](https://swii.sh/docs/)

The Python ASGI & asyncio SDK for [swii.sh](https://swii.sh) (`swiish`). Your asyncio or FastAPI app dials **out** to a swiish gateway over QUIC and receives public traffic as ordinary `(reader, writer)` streams, with no open inbound ports, no public IP and no proxy sidecar. See the [Python SDK guide](https://swii.sh/sdk/python/), [full documentation](https://swii.sh/docs/), and [tunnel comparisons](https://swii.sh/compare/).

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
        org="acme",                                       # → https://my-app.acme.swii.sh
        auth_token=os.environ.get("SWIISH_AUTH_TOKEN"),   # org-bound swt1. token
        name="my-app",
    )
    async with server:
        await server.serve_forever()

asyncio.run(main())
```

For raw asyncio `(reader, writer)` streams, use `SwiishServer.start_server(handle_client, ...)` with `get_stream_identity(reader)` / `get_stream_proof(reader)`.

## Multitenant Organizations & Custom Domains

Every organization runs in an isolated runtime with encrypted DNS TXT state (`_swiish.<org>.swii.sh`) and org-namespaced TLS certificates:

- **Platform portals**: `https://<name>.<org>.swii.sh` via `org` / `SWIISH_ORG`
- **Custom-domain portals**: `https://<name>.<domain>` (without the org slug) — verify ownership with `_swiish.<domain>` TXT and choose any of 5 TLS modes (`managed_acme`, `custom_acme`, `byoc`, `ssm`, or zero-knowledge `passthrough`):

```python
server = await serve_asgi(
    app,
    org="acme",
    domain="acme.com",   # derives SNI "my-app.acme.com" (no org slug)
    name="my-app",
    tls_enabled=True,
)
```

## Require sign-in at the gateway (OIDC)

```python
server = await serve_asgi(
    app,
    org="acme",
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
| `org` | `SWIISH_ORG` | Organization slug (e.g. `acme` for `<name>.acme.swii.sh`; fallback for `network_id`) |
| `domain` | `SWIISH_DOMAIN` | Verified org custom domain (derives `<name>.<domain>` SNI without org slug) |
| `network_id` | `SWIISH_NETWORK_ID` | Overlay network / realm (defaults to `org` when unset) |
| `auth_token` | `SWIISH_AUTH_TOKEN` | Shared token or org-bound `swt1.` capability token |
| `scheme` | `SWIISH_SCHEME` | Portal scheme, default `http` |
| `name` | `SWIISH_PORTAL_NAME` | Portal name (`my-app` or FQDN) |
| `ca_file` | `SWIISH_AUTH_CA` | CA bundle for gateway TLS and asymmetric stream proofs |
| `server_name` | `SWIISH_SERVER_NAME` | Override gateway TLS server name |
| `insecure_skip_verify` | `SWIISH_INSECURE_SKIP_VERIFY` | Skip gateway TLS verification (local dev only) |
| `tls_enabled` | `SWIISH_PORTAL_TLS_ENABLED` | Request an ACME certificate |
| `tls_sni` | `SWIISH_PORTAL_SNI` | Explicit custom public hostname (overrides `domain`) |
| `oidc` | – | `{"issuer", "client_id", "client_secret", "scopes", "redirect_url", "idp"}` |

`start()` raises `ValueError` if the gateway address or `network_id`/`org` is missing from both arguments and environment.
