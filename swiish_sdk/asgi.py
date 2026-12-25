import asyncio
import http
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote

from swiish_sdk.client import RequestIdentity, get_stream_identity, get_stream_proof

logger = logging.getLogger("swiish_sdk.asgi")

_MAX_HEADER_BYTES = 64 * 1024
_MAX_BODY_BYTES = 16 * 1024 * 1024
_MAX_TRAILER_HEADERS = 64
_MAX_TRAILER_BYTES = 16 * 1024
_READ_TIMEOUT_SECS = 30.0


def get_asgi_identity(scope: Dict[str, Any]) -> Optional[RequestIdentity]:
    """Return the verified RequestIdentity attached to an ASGI scope by swiish, if present."""
    if not scope:
        return None
    identity = scope.get("swiish_identity")
    if identity is not None:
        return identity
    state = scope.get("state")
    if isinstance(state, dict):
        return state.get("swiish_identity")
    return None


async def _read_http_head(reader: asyncio.StreamReader) -> Tuple[str, str, str, List[Tuple[bytes, bytes]]]:
    raw_head = await reader.readuntil(b"\r\n\r\n")
    if len(raw_head) > _MAX_HEADER_BYTES:
        raise ValueError("HTTP header section too large")

    lines = raw_head[:-4].split(b"\r\n")
    if not lines or not lines[0]:
        raise ValueError("empty HTTP request line")

    parts = lines[0].decode("latin-1").split(" ", 2)
    if len(parts) != 3:
        raise ValueError(f"malformed HTTP request line: {lines[0]!r}")

    method, raw_target, version_str = parts
    http_version = version_str.removeprefix("HTTP/") if version_str.startswith("HTTP/") else "1.1"

    headers: List[Tuple[bytes, bytes]] = []
    for line in lines[1:]:
        if b":" not in line:
            continue
        k, v = line.split(b":", 1)
        headers.append((k.strip().lower(), v.strip()))

    return method, raw_target, http_version, headers


async def _read_chunked_body(reader: asyncio.StreamReader) -> bytes:
    chunks: List[bytes] = []
    total_size = 0
    while True:
        size_line = await reader.readuntil(b"\r\n")
        size_str = size_line[:-2].split(b";", 1)[0].strip()
        chunk_size = int(size_str, 16)
        if chunk_size < 0:
            raise ValueError("negative chunk size")
        if total_size + chunk_size > _MAX_BODY_BYTES:
            raise ValueError("chunked request body too large")
        if chunk_size == 0:
            # Consume trailing headers / final CRLF with strict bounds
            trailer_count = 0
            trailer_bytes = 0
            while True:
                trailer = await reader.readuntil(b"\r\n")
                if trailer == b"\r\n":
                    break
                trailer_count += 1
                trailer_bytes += len(trailer)
                if trailer_count > _MAX_TRAILER_HEADERS or trailer_bytes > _MAX_TRAILER_BYTES:
                    raise ValueError("chunked trailers exceeded limit")
            break
        data = await reader.readexactly(chunk_size)
        chunks.append(data)
        total_size += chunk_size
        await reader.readexactly(2)  # CRLF after chunk
    return b"".join(chunks)


async def _read_body(reader: asyncio.StreamReader, headers: List[Tuple[bytes, bytes]]) -> bytes:
    te_values = [v.strip().lower() for k, v in headers if k == b"transfer-encoding"]
    cl_values = [v for k, v in headers if k == b"content-length"]
    if te_values and cl_values:
        raise ValueError("conflicting Transfer-Encoding and Content-Length headers")
    if len(te_values) > 1:
        raise ValueError("duplicate Transfer-Encoding headers")
    if te_values:
        if te_values[0] != b"chunked":
            raise ValueError(f"unsupported Transfer-Encoding: {te_values[0]!r}")
        return await _read_chunked_body(reader)
    if len(cl_values) > 1:
        raise ValueError("duplicate Content-Length headers")
    if len(cl_values) == 1:
        raw_cl = cl_values[0].decode("ascii").strip()
        if not raw_cl.isdigit():
            raise ValueError(f"invalid Content-Length: {raw_cl!r}")
        length = int(raw_cl)
        if length < 0 or length > _MAX_BODY_BYTES:
            raise ValueError(f"invalid or oversized Content-Length: {length}")
        if length > 0:
            return await reader.readexactly(length)
    return b""


def _reason_phrase(status_code: int) -> str:
    try:
        return http.HTTPStatus(status_code).phrase
    except ValueError:
        return "OK" if 200 <= status_code < 300 else ""


def make_asgi_handler(app: Callable) -> Callable:
    """Wrap an ASGI 3.0 application (FastAPI, Starlette, Litestar, etc.) as a swiish stream callback."""

    async def handle_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        response_started = False
        try:
            async with asyncio.timeout(_READ_TIMEOUT_SECS):
                method, raw_target, http_version, headers = await _read_http_head(reader)
                body = await _read_body(reader, headers)

            raw_path_str, _, query_str = raw_target.partition("?")
            raw_path = raw_path_str.encode("latin-1")
            path = unquote(raw_path_str)
            query_string = query_str.encode("latin-1")

            header_map = {k: v for k, v in headers}
            scheme = header_map.get(b"x-forwarded-proto", b"https").decode("latin-1") or "https"
            host_header = header_map.get(b"host", b"localhost").decode("latin-1")
            if ":" in host_header:
                server_host, _, port_str = host_header.rpartition(":")
                server_port = int(port_str) if port_str.isdigit() else (443 if scheme == "https" else 80)
            else:
                server_host = host_header
                server_port = 443 if scheme == "https" else 80

            proof = get_stream_proof(reader)
            identity = get_stream_identity(reader)

            scope: Dict[str, Any] = {
                "type": "http",
                "asgi": {"version": "3.0", "spec_version": "2.3"},
                "http_version": http_version,
                "method": method,
                "scheme": scheme,
                "path": path,
                "raw_path": raw_path,
                "query_string": query_string,
                "root_path": "",
                "headers": headers,
                "client": None,
                "server": (server_host, server_port),
                "state": {"swiish_identity": identity, "swiish_proof": proof},
                "swiish_proof": proof,
                "swiish_identity": identity,
            }

            body_sent = False

            async def receive() -> Dict[str, Any]:
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

            status_code = 200
            response_headers: List[Tuple[bytes, bytes]] = []
            use_chunked = False

            async def send(message: Dict[str, Any]) -> None:
                nonlocal response_started, status_code, response_headers, use_chunked
                msg_type = message.get("type")
                if msg_type == "http.response.start":
                    status_code = int(message["status"])
                    response_headers = [
                        (bytes(k), bytes(v)) for k, v in message.get("headers", [])
                    ]
                    has_cl = any(k.lower() == b"content-length" for k, _ in response_headers)
                    has_te = any(k.lower() == b"transfer-encoding" for k, _ in response_headers)
                    has_conn = any(k.lower() == b"connection" for k, _ in response_headers)
                    if not has_cl and not has_te:
                        use_chunked = True
                        response_headers.append((b"transfer-encoding", b"chunked"))
                    if not has_conn:
                        response_headers.append((b"connection", b"close"))

                    reason = _reason_phrase(status_code)
                    head_lines = [f"HTTP/1.1 {status_code} {reason}\r\n".encode("latin-1")]
                    for k, v in response_headers:
                        head_lines.append(k + b": " + v + b"\r\n")
                    head_lines.append(b"\r\n")
                    writer.write(b"".join(head_lines))
                    response_started = True
                elif msg_type == "http.response.body":
                    if not response_started:
                        raise RuntimeError("ASGI app sent http.response.body before http.response.start")
                    chunk = bytes(message.get("body", b""))
                    more_body = bool(message.get("more_body", False))
                    if use_chunked:
                        if chunk:
                            writer.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                        if not more_body:
                            writer.write(b"0\r\n\r\n")
                    elif chunk:
                        writer.write(chunk)
                    await writer.drain()

            await app(scope, receive, send)
            if not response_started:
                writer.write(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
        except asyncio.IncompleteReadError:
            pass
        except ValueError as exc:
            logger.warning("ASGI bad request: %s", exc)
            if not response_started:
                try:
                    writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                except Exception:
                    pass
        except Exception as exc:
            logger.error("ASGI stream error: %s", exc)
            if not response_started:
                try:
                    writer.write(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                except Exception:
                    pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    return handle_stream
