import asyncio
import os
import socket
import subprocess
import tempfile
import time
import datetime
import logging
import sys
import pytest
from swiish_sdk import start_server
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

# Configure python debug logging to stdout
logging.basicConfig(level=logging.DEBUG, stream=sys.stdout)

# Find an open port
def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def generate_self_signed_cert():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, u"localhost"),
    ])
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=10)
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName(u"localhost")]),
        critical=False,
    ).sign(private_key, hashes.SHA256())
    
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )
    return cert_pem, key_pem

@pytest.fixture
def gateway_config():
    quic_port = get_free_port()
    http_port = get_free_port()
    
    cert_pem, key_pem = generate_self_signed_cert()
    
    fd_cert, cert_path = tempfile.mkstemp(suffix=".crt")
    with os.fdopen(fd_cert, "wb") as f:
        f.write(cert_pem)
        
    fd_key, key_path = tempfile.mkstemp(suffix=".key")
    with os.fdopen(fd_key, "wb") as f:
        f.write(key_pem)
    
    config_content = f"""
log:
  level: "debug"
network:
  id: "test-net"
gateway:
  listen: "127.0.0.1:{quic_port}"
  domain: "localhost"
  allowed_domains:
    - "*.overlay"
    - "*.example.test"
  protocols:
    http:
      enabled: true
      port: {http_port}
auth:
  strategy: "token"
  token: "my-secret-token"
  cert: "{cert_path}"
  key: "{key_path}"
"""
    fd, path = tempfile.mkstemp(suffix=".yaml")
    with os.fdopen(fd, "w") as f:
        f.write(config_content)
    
    yield {"path": path, "quic_port": quic_port, "http_port": http_port, "cert_path": cert_path}
    
    for p in (path, cert_path, key_path):
        try:
            os.remove(p)
        except OSError:
            pass

import pytest_asyncio

@pytest_asyncio.fixture
async def gateway_server(gateway_config):
    # Find binary path via SWIISH_BIN or sibling swiish checkout
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
    candidates = [
        os.environ.get("SWIISH_BIN"),
        os.path.join(repo_root, "swiish/build/swiish"),
        os.path.join(repo_root, "build/swiish"),
        os.path.join(repo_root, "cmd/swiish/swiish"),
    ]
    binary_path = next((p for p in candidates if p and os.path.exists(p)), None)
    if not binary_path:
        pytest.skip("swiish gateway binary not found; set SWIISH_BIN to run E2E tests")
    
    # Spawn gateway subprocess
    env = os.environ.copy()
    env["SWIISH_CONFIG"] = gateway_config["path"]
    
    fd_log, log_path = tempfile.mkstemp(suffix=".log")
    log_file = os.fdopen(fd_log, "wb")
    
    proc = subprocess.Popen(
        [binary_path],
        env=env,
        stdout=log_file,
        stderr=log_file
    )
    
    await asyncio.sleep(1.5)
    if proc.poll() is not None:
        log_file.close()
        with open(log_path, "r") as f:
            print(f"Go gateway exited early with code {proc.returncode}")
            print("LOGS:")
            print(f.read())
        try:
            os.remove(log_path)
        except OSError:
            pass
        raise RuntimeError("Gateway failed to start")
    
    yield gateway_config
    
    proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        
    log_file.close()
    try:
        with open(log_path, "r") as f:
            print("\n=== GO GATEWAY LOGS ===")
            print(f.read())
            print("=======================\n")
    except Exception as e:
        print(f"Failed to read gateway logs: {e}")
        
    try:
        os.remove(log_path)
    except OSError:
        pass

@pytest.mark.asyncio
async def test_python_sdk_e2e(gateway_server):
    quic_port = gateway_server["quic_port"]
    http_port = gateway_server["http_port"]

    received_request = asyncio.Event()

    async def handle_client(reader, writer):
        # Read HTTP request headers
        data = await reader.read(1024)
        assert b"GET / HTTP/1.1" in data
        
        # Write HTTP response back
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\nConnection: close\r\n\r\nHello from Python!")
        await writer.drain()
        writer.close()
        received_request.set()

    # Start SwiishServer with real CA verification and register portal http://python-service.overlay
    server = await start_server(
        client_connected_cb=handle_client,
        gateway_addr=f"127.0.0.1:{quic_port}",
        server_name="localhost",
        ca_file=gateway_server["cert_path"],
        network_id="test-net",
        auth_token="my-secret-token",
        scheme="http",
        name="python-service.overlay",
    )

    async with server:
        # Give SDK listener time to connect and handshake
        await asyncio.sleep(1.5)
        
        async with asyncio.timeout(10.0):
            # 1. Connect to gateway's HTTP proxy port
            reader, writer = await asyncio.open_connection("127.0.0.1", http_port)
            
            # 2. Write HTTP request targeting the python-service portal
            req = b"GET / HTTP/1.1\r\nHost: python-service.overlay\r\nConnection: close\r\n\r\n"
            writer.write(req)
            await writer.drain()
            
            # 3. Read response
            resp = await reader.read(4096)
            writer.close()
            await writer.wait_closed()
            
            # 4. Verify the response contains the Python SDK server's answer
            assert b"Hello from Python!" in resp
            assert received_request.is_set()

@pytest.mark.asyncio
async def test_python_sdk_custom_sni(gateway_server):
    quic_port = gateway_server["quic_port"]
    http_port = gateway_server["http_port"]

    received_request = asyncio.Event()

    async def handle_client(reader, writer):
        data = await reader.read(1024)
        assert b"GET / HTTP/1.1" in data
        assert b"Host: py-custom.example.test" in data

        body = b"Hello from Python custom SNI!"
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        received_request.set()

    server = await start_server(
        client_connected_cb=handle_client,
        gateway_addr=f"127.0.0.1:{quic_port}",
        server_name="localhost",
        ca_file=gateway_server["cert_path"],
        network_id="test-net",
        auth_token="my-secret-token",
        scheme="http",
        name="py-internal",
        tls_enabled=True,
        tls_sni="py-custom.example.test",
    )

    async with server:
        await asyncio.sleep(1.5)

        async with asyncio.timeout(10.0):
            reader, writer = await asyncio.open_connection("127.0.0.1", http_port)
            req = b"GET / HTTP/1.1\r\nHost: py-custom.example.test\r\nConnection: close\r\n\r\n"
            writer.write(req)
            await writer.drain()

            resp = await reader.read(4096)
            writer.close()
            await writer.wait_closed()

            assert b"Hello from Python custom SNI!" in resp
            assert received_request.is_set()


@pytest.mark.asyncio
async def test_python_sdk_rejects_untrusted_gateway(gateway_server):
    """Connecting to a self-signed gateway without ca_file or insecure_skip_verify must fail TLS."""
    quic_port = gateway_server["quic_port"]
    server = await start_server(
        client_connected_cb=lambda r, w: None,
        gateway_addr=f"127.0.0.1:{quic_port}",
        server_name="localhost",
        network_id="test-net",
        auth_token="my-secret-token",
        scheme="http",
        name="should-not-connect.overlay",
    )
    async with server:
        deadline = time.time() + 5.0
        while server._last_error is None and time.time() < deadline:
            await asyncio.sleep(0.05)
        assert not server._ready.is_set()
        assert server._last_error is not None


@pytest.mark.asyncio
async def test_python_sdk_serve_asgi_e2e(gateway_server):
    from swiish_sdk import get_asgi_identity, serve_asgi

    quic_port = gateway_server["quic_port"]
    http_port = gateway_server["http_port"]

    async def asgi_app(scope, receive, send):
        assert scope["type"] == "http"
        assert scope["swiish_proof"] is not None
        assert get_asgi_identity(scope) is None or scope["swiish_identity"] is not None
        msg = await receive()
        body = f"method={scope['method']} path={scope['path']} qs={scope['query_string'].decode()} body={msg['body'].decode()}".encode()
        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"text/plain"), (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body, "more_body": False})

    server = await serve_asgi(
        asgi_app,
        gateway_addr=f"127.0.0.1:{quic_port}",
        server_name="localhost",
        ca_file=gateway_server["cert_path"],
        network_id="test-net",
        auth_token="my-secret-token",
        scheme="http",
        name="asgi-app.overlay",
    )

    async with server:
        await asyncio.wait_for(server._ready.wait(), timeout=5.0)
        await asyncio.sleep(0.3)

        async with asyncio.timeout(10.0):
            reader, writer = await asyncio.open_connection("127.0.0.1", http_port)
            payload = b"hello-asgi"
            req = (
                f"POST /items/42?ok=1 HTTP/1.1\r\n"
                f"Host: asgi-app.overlay\r\n"
                f"Content-Length: {len(payload)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode() + payload
            writer.write(req)
            await writer.drain()

            resp = await reader.read(4096)
            writer.close()
            await writer.wait_closed()

            assert b"200 OK" in resp
            assert b"method=POST path=/items/42 qs=ok=1 body=hello-asgi" in resp


def test_verify_proof_asymmetric_rsa_ecdsa_ed25519():
    import hashlib
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
    from swiish_sdk.client import (
        PROOF_VERSION_V2,
        get_signable_bytes_v2,
        verify_proof_asymmetric,
        verify_proof_hmac,
        verify_target_portal,
    )
    from swiish_sdk.pb import connect_pb2

    now = datetime.datetime.now(datetime.timezone.utc)

    def make_pair(kind: str):
        if kind == "rsa":
            return rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if kind == "ecdsa":
            return ec.generate_private_key(ec.SECP256R1())
        if kind == "ed25519":
            return ed25519.Ed25519PrivateKey.generate()
        raise ValueError(kind)

    for kind in ("rsa", "ecdsa", "ed25519"):
        ca_key = make_pair(kind)
        leaf_key = make_pair(kind)

        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ca")])
        leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gw-1")])
        sig_hash = None if kind == "ed25519" else hashes.SHA256()

        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, sig_hash)
        )
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(leaf_name)
            .issuer_name(ca_name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, sig_hash)
        )

        proof = connect_pb2.StreamAuthorizationProof(
            session_id="sess-py",
            expires_at=int(time.time()) + 300,
            target_portal="http://app",
            version=PROOF_VERSION_V2,
            client=connect_pb2.ClientIdentity(user_id="alice", realm="acme", claims={"email": "alice@example.com"}),
        )
        signable = get_signable_bytes_v2(proof, "gw-1")
        if kind == "rsa":
            sig = leaf_key.sign(signable, padding.PKCS1v15(), hashes.SHA256())
        elif kind == "ecdsa":
            sig = leaf_key.sign(signable, ec.ECDSA(hashes.SHA256()))
        else:
            sig = leaf_key.sign(hashlib.sha256(signable).digest())

        proof.hops.append(
            connect_pb2.HopSignature(
                node_id="gw-1",
                signature=sig,
                key_type="ed25519" if kind == "ed25519" else "asymmetric",
                cert=leaf_cert.public_bytes(serialization.Encoding.DER),
            )
        )

        assert verify_proof_asymmetric(proof, [ca_cert]) is True, f"{kind} valid proof failed"
        assert verify_proof_asymmetric(proof, []) is False, f"{kind} empty CA must fail"
        assert verify_target_portal(proof, "http://app") is True
        assert verify_target_portal(proof, "http://other") is False

        # Reject unsupported proof version
        bad_ver = connect_pb2.StreamAuthorizationProof()
        bad_ver.CopyFrom(proof)
        bad_ver.version = 99
        assert verify_proof_asymmetric(bad_ver, [ca_cert]) is False, f"{kind} unsupported version must fail"

        # Reject CA cert used as leaf
        ca_leaf = connect_pb2.StreamAuthorizationProof()
        ca_leaf.CopyFrom(proof)
        ca_leaf.hops[0].cert = ca_cert.public_bytes(serialization.Encoding.DER)
        ca_leaf.hops[0].node_id = "test-ca"
        assert verify_proof_asymmetric(ca_leaf, [ca_cert]) is False, f"{kind} CA leaf must fail"

        # Reject expired proof
        expired = connect_pb2.StreamAuthorizationProof()
        expired.CopyFrom(proof)
        expired.expires_at = 1
        assert verify_proof_asymmetric(expired, [ca_cert]) is False, f"{kind} expired proof must fail"

        # Tamper claim
        bad = connect_pb2.StreamAuthorizationProof()
        bad.CopyFrom(proof)
        bad.client.claims["email"] = "eve@example.com"
        assert verify_proof_asymmetric(bad, [ca_cert]) is False, f"{kind} tampered claim must fail"

    # Reject expired HMAC proof directly too
    expired_hmac = connect_pb2.StreamAuthorizationProof(
        session_id="s", expires_at=1, target_portal="http://app", version=PROOF_VERSION_V2,
        hops=[connect_pb2.HopSignature(node_id="gw-1", key_type="hmac-sha256", signature=b"\x00" * 32)],
    )
    assert verify_proof_hmac(expired_hmac, b"secret") is False


def test_get_stream_proof_and_env_fallbacks(monkeypatch):
    from swiish_sdk import SwiishServer, get_stream_proof

    class _Stream:
        pass

    s = _Stream()
    assert get_stream_proof(s) is None
    s.swiish_proof = "proof"
    assert get_stream_proof(s) == "proof"

    monkeypatch.setenv("SWIISH_GATEWAY", "gw.example.com:5858")
    monkeypatch.setenv("SWIISH_NETWORK_ID", "env-net")
    monkeypatch.setenv("SWIISH_PORTAL_NAME", "env-app")
    monkeypatch.setenv("SWIISH_PORTAL_TLS_ENABLED", "true")
    monkeypatch.setenv("SWIISH_PORTAL_SNI", "app.example.com")
    monkeypatch.delenv("SWIISH_SCHEME", raising=False)
    srv = SwiishServer(lambda r, w: None)
    assert srv.gateway_addr == "gw.example.com:5858"
    assert srv.network_id == "env-net"
    assert srv.name == "env-app"
    assert srv.scheme == "http"
    assert srv.tls_enabled is True
    assert srv.tls_sni == "app.example.com"

    explicit = SwiishServer(lambda r, w: None, gateway_addr="other:1", name="explicit", tls_enabled=False)
    assert explicit.gateway_addr == "other:1"
    assert explicit.name == "explicit"
    assert explicit.tls_enabled is False


@pytest.mark.asyncio
async def test_start_requires_gateway_and_network(monkeypatch):
    from swiish_sdk import SwiishServer

    monkeypatch.delenv("SWIISH_GATEWAY", raising=False)
    monkeypatch.delenv("SWIISH_NETWORK_ID", raising=False)
    monkeypatch.delenv("SWIISH_ORG", raising=False)
    with pytest.raises(ValueError):
        await SwiishServer.start_server(lambda r, w: None)


def test_multitenant_org_and_domain_defaults(monkeypatch):
    from swiish_sdk import SwiishServer

    monkeypatch.delenv("SWIISH_NETWORK_ID", raising=False)
    monkeypatch.delenv("SWIISH_PORTAL_SNI", raising=False)
    monkeypatch.setenv("SWIISH_ORG", "acme")
    monkeypatch.setenv("SWIISH_DOMAIN", "acme.com")
    monkeypatch.setenv("SWIISH_PORTAL_NAME", "api")

    srv = SwiishServer(lambda r, w: None)
    assert srv.org == "acme"
    assert srv.network_id == "acme"
    assert srv.domain == "acme.com"
    assert srv.tls_sni == "api.acme.com"

    explicit_sni = SwiishServer(
        lambda r, w: None,
        org="beta",
        domain="beta.io",
        name="api",
        tls_sni="custom.beta.io",
    )
    assert explicit_sni.network_id == "beta"
    assert explicit_sni.tls_sni == "custom.beta.io"

    already_qualified = SwiishServer(
        lambda r, w: None,
        org="acme",
        domain=".ACME.com",
        name="api.acme.com",
    )
    assert already_qualified.tls_sni == "api.acme.com"


def test_v2_proof_digest_vector():
    from swiish_sdk.client import PROOF_VERSION_V2, get_signable_bytes_v2
    from swiish_sdk.pb import connect_pb2

    proof = connect_pb2.StreamAuthorizationProof(
        session_id="sess-vector-1",
        expires_at=1893456000,
        target_portal="http://app.acme.swii.sh",
        version=PROOF_VERSION_V2,
        client=connect_pb2.ClientIdentity(
            user_id="alice",
            realm="acme",
            claims={"email": "alice@example.com", "role": "admin"},
        ),
        hops=[
            connect_pb2.HopSignature(
                node_id="gw-1",
                key_type="hmac-sha256",
                signature=bytes([0x01, 0x02, 0x03, 0x04]),
            )
        ],
    )
    assert get_signable_bytes_v2(proof, "relay-2").hex() == "81d51e377e2e1f9f701ce5e45e883a51ebb072f40f66f2b4ef4118c3fd2d49d6"


@pytest.mark.asyncio
async def test_token_url_rejects_insecure_remote():
    from swiish_sdk.token import TokenResolver

    resolver = TokenResolver(
        auth_token="swk1.dummy",
        token_url="http://console.example.com/auth/token",
    )
    with pytest.raises(ValueError):
        await resolver.resolve_token()


@pytest.mark.asyncio
async def test_asgi_rejects_cl_te_smuggling():
    import asyncio
    from swiish_sdk.asgi import make_asgi_handler

    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    reader = asyncio.StreamReader()
    reader.feed_data(
        b"POST / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 5\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"0\r\n\r\n"
    )
    reader.feed_eof()

    written = bytearray()

    class _Writer:
        def write(self, data):
            written.extend(data)

        async def drain(self):
            pass

        def close(self):
            pass

        async def wait_closed(self):
            pass

    handler = make_asgi_handler(app)
    await handler(reader, _Writer())
    assert called is False
    assert b"400" in bytes(written)

