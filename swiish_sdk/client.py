import asyncio
import datetime
import hashlib
import hmac
import logging
import os
import ssl
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from aioquic.asyncio.client import connect
from aioquic.quic.configuration import QuicConfiguration
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from swiish_sdk.framing import Frame, write_frame
from swiish_sdk.pb import connect_pb2, edge_pb2
from swiish_sdk.token import TokenProvider, TokenResolver, resolve_token_url

logger = logging.getLogger("swiish_sdk")


def _env_bool(val: Optional[str]) -> bool:
    return (val or "").strip().lower() in ("1", "true", "yes", "on")


@dataclass
class RequestIdentity:
    user_id: str
    realm: str
    email: str = ""
    username: str = ""
    name: str = ""
    roles: List[str] = field(default_factory=list)
    claims: Dict[str, str] = field(default_factory=dict)
    proof: Optional[connect_pb2.StreamAuthorizationProof] = None


def get_stream_proof(stream: Any) -> Optional[connect_pb2.StreamAuthorizationProof]:
    """Return the verified StreamAuthorizationProof attached to an accepted stream, if present."""
    return getattr(stream, "swiish_proof", None)


def get_stream_identity(stream: Any) -> Optional[RequestIdentity]:
    """Return the structured verified RequestIdentity from an accepted stream, if present."""
    proof = get_stream_proof(stream)
    if proof is None or not proof.HasField("client"):
        return None
    claims = dict(proof.client.claims)
    raw_roles = claims.get("roles", "")
    roles = [r.strip() for r in raw_roles.split(",") if r.strip()]
    return RequestIdentity(
        user_id=proof.client.user_id,
        realm=proof.client.realm,
        email=claims.get("email", ""),
        username=claims.get("preferred_username", ""),
        name=claims.get("name", ""),
        roles=roles,
        claims=claims,
        proof=proof,
    )


def _resolve_domain_sni(name: str, domain: str) -> str:
    dom = (domain or "").strip().lower().lstrip(".")
    pname = (name or "").strip()
    if not dom or not pname:
        return ""
    if pname.lower().endswith(f".{dom}"):
        return pname
    return f"{pname}.{dom}"


class SwiishServer:
    def __init__(
        self,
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
    ):
        self.client_connected_cb = client_connected_cb
        self.gateway_addr = gateway_addr or os.getenv("SWIISH_GATEWAY", "")
        self.org = (org if org is not None else os.getenv("SWIISH_ORG", "")).strip()
        self.domain = (domain if domain is not None else os.getenv("SWIISH_DOMAIN", "")).strip()
        self.network_id = (network_id or os.getenv("SWIISH_NETWORK_ID", "") or self.org).strip()
        self.auth_token = auth_token if auth_token is not None else os.getenv("SWIISH_AUTH_TOKEN", "")
        self.app_key = app_key if app_key is not None else os.getenv("SWIISH_APP_KEY", "")
        self.oidc_token = oidc_token if oidc_token is not None else os.getenv("SWIISH_OIDC_TOKEN", "")
        self.oidc_token_file = (
            oidc_token_file if oidc_token_file is not None else os.getenv("SWIISH_OIDC_TOKEN_FILE", "")
        )
        self.token_url = token_url if token_url is not None else (os.getenv("SWIISH_TOKEN_URL") or None)
        self.scheme = scheme or os.getenv("SWIISH_SCHEME", "") or "http"
        self.name = name if name is not None else os.getenv("SWIISH_PORTAL_NAME", "")
        self.ca_file = ca_file if ca_file is not None else (os.getenv("SWIISH_AUTH_CA") or None)
        self.server_name = server_name if server_name is not None else (os.getenv("SWIISH_SERVER_NAME") or None)
        self.tls_enabled = _env_bool(os.getenv("SWIISH_PORTAL_TLS_ENABLED")) if tls_enabled is None else bool(tls_enabled)
        resolved_sni = tls_sni if tls_sni is not None else os.getenv("SWIISH_PORTAL_SNI", "")
        if not resolved_sni.strip():
            resolved_sni = _resolve_domain_sni(self.name, self.domain)
        self.tls_sni = resolved_sni
        self.oidc = oidc
        self.insecure_skip_verify = (
            _env_bool(os.getenv("SWIISH_INSECURE_SKIP_VERIFY"))
            if insecure_skip_verify is None
            else bool(insecure_skip_verify)
        )
        self._token_resolver = TokenResolver(
            gateway_addr=self.gateway_addr,
            org=self.org,
            network_id=self.network_id,
            auth_token=self.auth_token,
            app_key=self.app_key,
            oidc_token=self.oidc_token,
            oidc_token_file=self.oidc_token_file,
            token_url=self.token_url,
            token_provider=token_provider,
            oidc_token_provider=oidc_token_provider,
            ca_file=self.ca_file,
            insecure_skip_verify=self.insecure_skip_verify,
        )

        self._task: Optional[asyncio.Task] = None
        self._closed = asyncio.Event()
        self._ready = asyncio.Event()
        self._last_error: Optional[BaseException] = None

    @classmethod
    async def start_server(
        cls,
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
    ) -> "SwiishServer":
        server = cls(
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
        await server.start()
        return server

    @classmethod
    async def start_asgi(
        cls,
        app: Callable,
        **kwargs: Any,
    ) -> "SwiishServer":
        from swiish_sdk.asgi import make_asgi_handler

        return await cls.start_server(make_asgi_handler(app), **kwargs)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()

    async def start(self) -> None:
        if not self.gateway_addr:
            raise ValueError("gateway_addr (or SWIISH_GATEWAY) is required")
        if not self.network_id:
            raise ValueError("network_id / org (or SWIISH_NETWORK_ID / SWIISH_ORG) is required")
        if not (self.auth_token or self._token_resolver.has_dynamic_credentials() or self.ca_file):
            raise ValueError(
                "at least one credential (auth_token, app_key, oidc_token, oidc_token_file, token_provider, or ca_file) is required"
            )
        self._task = asyncio.create_task(self._run_loop())

    async def close(self) -> None:
        self._closed.set()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def serve_forever(self) -> None:
        await self._closed.wait()

    def _build_quic_configuration(self, host: str) -> QuicConfiguration:
        configuration = QuicConfiguration(
            is_client=True,
            alpn_protocols=["swiish", "quic", "amp"],
            server_name=self.server_name or host,
        )
        if self.insecure_skip_verify:
            configuration.verify_mode = ssl.CERT_NONE
        else:
            configuration.verify_mode = ssl.CERT_REQUIRED
            if self.ca_file:
                configuration.load_verify_locations(cafile=self.ca_file)
        return configuration

    async def _run_loop(self) -> None:
        addr = self.gateway_addr
        if "://" not in addr:
            addr = f"quic://{addr}"
        parsed = urlparse(addr)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 5858

        # Load trust anchors for proof validation if cert-based
        ca_certs: List[x509.Certificate] = []
        if self.ca_file:
            with open(self.ca_file, "rb") as f:
                ca_certs = x509.load_pem_x509_certificates(f.read())

        configuration = self._build_quic_configuration(host)

        def make_stream_handler(active_token: str) -> Callable:
            def stream_handler(reader, writer) -> None:
                asyncio.create_task(async_stream_handler(reader, writer, active_token))

            return stream_handler

        async def async_stream_handler(reader, writer, active_token: str) -> None:
            try:
                async with asyncio.timeout(10.0):
                    len_buf = await reader.readexactly(4)
                    length = int.from_bytes(len_buf, byteorder="big")
                    if length == 0 or length > 65536:
                        writer.close()
                        return

                    payload = await reader.readexactly(length)

                portal_id = ""
                verified_proof: Optional[connect_pb2.StreamAuthorizationProof] = None

                if len(payload) > 0 and payload[0] == 0x00:
                    proof = connect_pb2.StreamAuthorizationProof()
                    proof.ParseFromString(payload[1:])

                    if proof.expires_at <= 0 or time.time() > proof.expires_at:
                        logger.error("proof expired or missing expiration")
                        writer.close()
                        return

                    has_cert = any(len(h.cert) > 0 for h in proof.hops)
                    if has_cert:
                        verified = bool(ca_certs) and verify_proof_asymmetric(proof, ca_certs)
                    elif active_token:
                        verified = verify_proof_hmac(proof, active_token.encode("utf-8"))
                    else:
                        verified = False

                    if not verified:
                        logger.error("proof signature verification failed")
                        writer.close()
                        return

                    expected_portal = f"{self.scheme}://{self.name}" if self.scheme and self.name else ""
                    expected_sni = f"{self.scheme}://{self.tls_sni}" if self.scheme and self.tls_sni else ""
                    portal_ok = verify_target_portal(proof, expected_portal) or (
                        bool(expected_sni) and verify_target_portal(proof, expected_sni)
                    )
                    if not portal_ok:
                        logger.error("proof target_portal mismatch: %s", proof.target_portal)
                        writer.close()
                        return

                    portal_id = proof.target_portal
                    verified_proof = proof
                else:
                    # Fail closed: reject unauthenticated legacy streams.
                    logger.error("rejected unauthenticated legacy stream")
                    writer.close()
                    return

                setattr(writer, "swiish_proof", verified_proof)
                setattr(reader, "swiish_proof", verified_proof)
                logger.debug(f"accepted stream verified for portal: {portal_id}")

                if asyncio.iscoroutinefunction(self.client_connected_cb):
                    await self.client_connected_cb(reader, writer)
                else:
                    self.client_connected_cb(reader, writer)
            except Exception as e:
                logger.error(f"error handling incoming stream: {e}")
                writer.close()

        while not self._closed.is_set():
            try:
                session_token = await self._token_resolver.resolve_token()
                logger.info(f"connecting to swiish gateway at {host}:{port}")
                async with connect(
                    host,
                    port,
                    configuration=configuration,
                    stream_handler=make_stream_handler(session_token),
                ) as client:
                    async with asyncio.timeout(5.0):
                        ctrl_reader, ctrl_writer = await client.create_stream()

                        hello = edge_pb2.Hello(
                            network_id=self.network_id,
                            token=edge_pb2.Token(value=session_token),
                        )
                        msg = edge_pb2.Message(hello=hello)
                        frame = Frame(data=msg.SerializeToString())
                        await write_frame(ctrl_writer, frame)

                        sub_kwargs: Dict[str, Any] = {
                            "scheme": self.scheme,
                            "name": self.name,
                            "addr": "",
                        }
                        if self.tls_enabled or self.tls_sni:
                            sub_kwargs["tls"] = edge_pb2.TLSConfig(
                                enabled=self.tls_enabled,
                                sni=self.tls_sni,
                            )
                        if self.oidc:
                            sub_kwargs["oidc"] = edge_pb2.OIDCConfig(
                                issuer=self.oidc.get("issuer", ""),
                                client_id=self.oidc.get("client_id", ""),
                                client_secret=self.oidc.get("client_secret", ""),
                                scopes=self.oidc.get("scopes", []) or [],
                                redirect_url=self.oidc.get("redirect_url", ""),
                            )
                            if self.oidc.get("idp"):
                                sub_kwargs["meta"] = {"oidc.idp": self.oidc["idp"]}
                        sub = edge_pb2.Sub(**sub_kwargs)
                        msg = edge_pb2.Message(sub=sub)
                        frame = Frame(data=msg.SerializeToString())
                        await write_frame(ctrl_writer, frame)

                    self._last_error = None
                    self._ready.set()
                    logger.info(f"successfully subscribed portal {self.scheme}://{self.name} upstream")

                    while not self._closed.is_set():
                        await asyncio.sleep(5)
            except asyncio.CancelledError:
                break
            except Exception as e:
                self._last_error = e
                self._token_resolver.invalidate()
                logger.error(f"connection error: {e}, retrying in 2 seconds...")
                await asyncio.sleep(2)


# Signature chain verification helpers

def verify_target_portal(proof: connect_pb2.StreamAuthorizationProof, expected_portal: str) -> bool:
    if not proof.target_portal:
        return False
    if expected_portal and proof.target_portal != expected_portal:
        return False
    return True


def get_signable_bytes(proof: connect_pb2.StreamAuthorizationProof, node_id: str) -> bytes:
    h = hashlib.sha256()
    h.update(proof.session_id.encode("utf-8"))
    h.update(struct.pack(">Q", proof.expires_at))
    h.update(proof.target_portal.encode("utf-8"))

    if proof.HasField("client"):
        h.update(proof.client.user_id.encode("utf-8"))
        h.update(proof.client.realm.encode("utf-8"))
        for k in sorted(proof.client.claims.keys()):
            h.update(k.encode("utf-8"))
            h.update(proof.client.claims[k].encode("utf-8"))

    h.update(node_id.encode("utf-8"))
    for hop in proof.hops:
        h.update(hop.node_id.encode("utf-8"))
        h.update(hop.signature)

    return h.digest()


PROOF_VERSION_V2 = 2
_PROOF_V2_DOMAIN = b"swiish-proof-v2\x00"


def _write_len_prefixed(h: "hashlib._Hash", data: bytes) -> None:
    h.update(struct.pack(">I", len(data)))
    h.update(data)


def get_signable_bytes_v2(proof: connect_pb2.StreamAuthorizationProof, node_id: str) -> bytes:
    h = hashlib.sha256()
    h.update(_PROOF_V2_DOMAIN)
    _write_len_prefixed(h, proof.session_id.encode("utf-8"))
    h.update(struct.pack(">Q", proof.expires_at))
    _write_len_prefixed(h, proof.target_portal.encode("utf-8"))

    if proof.HasField("client"):
        h.update(b"\x01")
        _write_len_prefixed(h, proof.client.user_id.encode("utf-8"))
        _write_len_prefixed(h, proof.client.realm.encode("utf-8"))
        h.update(struct.pack(">I", len(proof.client.claims)))
        for k in sorted(proof.client.claims.keys(), key=lambda s: s.encode("utf-8")):
            _write_len_prefixed(h, k.encode("utf-8"))
            _write_len_prefixed(h, proof.client.claims[k].encode("utf-8"))
    else:
        h.update(b"\x00")

    _write_len_prefixed(h, node_id.encode("utf-8"))
    h.update(struct.pack(">I", len(proof.hops)))
    for hop in proof.hops:
        _write_len_prefixed(h, hop.node_id.encode("utf-8"))
        _write_len_prefixed(h, hop.signature)

    return h.digest()


def _signable_bytes_for_version(proof: connect_pb2.StreamAuthorizationProof, node_id: str) -> Optional[bytes]:
    ver = getattr(proof, "version", 0)
    if ver in (0, 1):
        return get_signable_bytes(proof, node_id)
    if ver == PROOF_VERSION_V2:
        return get_signable_bytes_v2(proof, node_id)
    return None


def verify_proof_hmac(proof: connect_pb2.StreamAuthorizationProof, token: bytes) -> bool:
    if proof.expires_at <= 0 or time.time() > proof.expires_at:
        return False
    if len(proof.hops) == 0 or not token:
        return False
    for i, hop in enumerate(proof.hops):
        if hop.key_type != "hmac-sha256":
            return False
        sub_proof = connect_pb2.StreamAuthorizationProof()
        sub_proof.CopyFrom(proof)
        del sub_proof.hops[i:]

        signable = _signable_bytes_for_version(sub_proof, hop.node_id)
        if signable is None:
            return False
        expected = hmac.new(token, signable, hashlib.sha256).digest()

        if not hmac.compare_digest(hop.signature, expected):
            return False
    return True


def _cert_valid_at(cert: x509.Certificate, now_utc: datetime.datetime) -> bool:
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return nb <= now_utc <= na


def _cert_is_ca(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        return bool(bc.ca)
    except x509.ExtensionNotFound:
        return False


def _cert_allows_digital_signature(cert: x509.Certificate) -> bool:
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        return bool(ku.digital_signature)
    except x509.ExtensionNotFound:
        return True


def _verify_cert_by_ca(cert: x509.Certificate, ca: x509.Certificate) -> bool:
    if cert.issuer != ca.subject:
        return False
    ca_pub = ca.public_key()
    try:
        if isinstance(ca_pub, rsa.RSAPublicKey):
            ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
            return True
        if isinstance(ca_pub, ec.EllipticCurvePublicKey):
            ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
            return True
        if isinstance(ca_pub, ed25519.Ed25519PublicKey):
            ca_pub.verify(cert.signature, cert.tbs_certificate_bytes)
            return True
    except Exception:
        return False
    return False


def verify_proof_asymmetric(proof: connect_pb2.StreamAuthorizationProof, ca_certs: List[x509.Certificate]) -> bool:
    if proof.expires_at <= 0 or time.time() > proof.expires_at:
        return False
    if len(proof.hops) == 0 or not ca_certs:
        return False

    now_utc = datetime.datetime.now(datetime.timezone.utc)

    for i, hop in enumerate(proof.hops):
        if hop.key_type not in ("asymmetric", "ed25519"):
            return False
        if not hop.cert:
            return False
        try:
            cert = x509.load_der_x509_certificate(hop.cert)
            if _cert_is_ca(cert) or not _cert_allows_digital_signature(cert):
                return False
            if not _cert_valid_at(cert, now_utc):
                return False

            cn_attributes = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            if not cn_attributes or cn_attributes[0].value != hop.node_id:
                return False

            verified_ca = any(_cert_valid_at(ca, now_utc) and _verify_cert_by_ca(cert, ca) for ca in ca_certs)
            if not verified_ca:
                return False

            pub_key = cert.public_key()
            is_ed = isinstance(pub_key, ed25519.Ed25519PublicKey)
            if (is_ed and hop.key_type != "ed25519") or (not is_ed and hop.key_type != "asymmetric"):
                return False

            sub_proof = connect_pb2.StreamAuthorizationProof()
            sub_proof.CopyFrom(proof)
            del sub_proof.hops[i:]

            signable = _signable_bytes_for_version(sub_proof, hop.node_id)
            if signable is None:
                return False
            if isinstance(pub_key, rsa.RSAPublicKey):
                pub_key.verify(
                    hop.signature,
                    signable,
                    padding.PKCS1v15(),
                    hashes.SHA256(),
                )
            elif isinstance(pub_key, ec.EllipticCurvePublicKey):
                pub_key.verify(
                    hop.signature,
                    signable,
                    ec.ECDSA(hashes.SHA256()),
                )
            elif is_ed:
                digest = hashlib.sha256(signable).digest()
                pub_key.verify(hop.signature, digest)
            else:
                return False
        except Exception:
            return False
    return True
