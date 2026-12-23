"""TLS certificate lifecycle and introspection.

The collector can run in three modes (``WELC_TLS_MODE``):

``off``
    No TLS material is required or reported.
``provided``
    The operator supplies ``server-cert.pem``, ``server-key.pem`` and
    ``ca.pem`` in ``WELC_CERT_DIR``.  Missing files are a hard startup error.
``auto``
    Missing material is generated in-process: a 10-year RSA-4096 collector CA
    and a 1-year server certificate signed by it.  An existing CA is never
    regenerated.

Everything uses the ``cryptography`` package; we never shell out to openssl so
the container does not need the CLI installed.
"""
import copy
import hashlib
import ipaddress
import logging
import os
import re
import ssl
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.config import settings
from app.endpoint import WEF_HOSTNAME_FILE, configured_address

logger = logging.getLogger(__name__)

CA_COMMON_NAME = "Event Horizon Collector CA"
CA_CLIENT_COMMON_NAME = "Event Horizon Collector Client CA"
CA_VALIDITY_DAYS = 3650
SERVER_VALIDITY_DAYS = 365
# In auto mode a server certificate this close to expiry is reissued, at
# startup or by the daily check (certificate_pass).
RENEW_BEFORE_DAYS = 30

_GEN_LOCK = threading.Lock()
_STATUS_CACHE: dict = {"key": None, "value": None}
# Certificate directories already warned about legacy single-CA mode, so the
# daily certificate pass does not repeat the warning every day.
_LEGACY_WARNED: set[str] = set()
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# The HTTPS listener's SSL context (WELC_WEB_TLS), registered by the launcher,
# and the certificate it serves.  A renewal is loaded into the same context.
_LISTENER: dict = {"context": None, "cert": None, "key": None, "loaded": None}


def _resolve(name: str) -> Path:
    """Resolve a configured filename against ``cert_dir`` unless absolute."""
    path = Path(name)
    if path.is_absolute():
        return path
    return Path(settings.cert_dir) / path


def cert_paths() -> dict[str, Path]:
    ca = _resolve(settings.tls_ca_file)
    # The CA private key sits next to the CA certificate as ca-key.pem, the
    # layout certificate directories from earlier revisions already use.  The
    # client CA signs only per-machine WEF client certificates; it is never
    # trusted as a TLS root by guests.
    return {
        "cert": _resolve(settings.tls_cert_file),
        "key": _resolve(settings.tls_key_file),
        "ca": ca,
        "ca_key": ca.parent / "ca-key.pem",
        "client_ca": ca.parent / "client-ca.pem",
        "client_ca_key": ca.parent / "client-ca-key.pem",
    }


def client_ca_paths() -> dict:
    """The CA that signs WEF client certificates, and whether it is split.

    A separate ``client-ca.pem`` next to the server CA means split mode.  With
    no client CA the legacy single-CA layout applies: client certificates are
    signed by the server CA, exactly as earlier releases did.
    """
    paths = cert_paths()
    if paths["client_ca"].is_file() or paths["client_ca_key"].is_file():
        return {"cert": paths["client_ca"], "key": paths["client_ca_key"], "split": True}
    return {"cert": paths["ca"], "key": paths["ca_key"], "split": False}


def _mode() -> str:
    mode = (settings.tls_mode or "auto").strip().lower()
    if mode not in ("auto", "provided", "off"):
        logger.warning("Unknown WELC_TLS_MODE=%r; falling back to 'auto'", settings.tls_mode)
        return "auto"
    return mode


def tls_mode() -> str:
    """The effective TLS mode: ``auto``, ``provided`` or ``off``."""
    return _mode()


def _apply_key_group(path: Path) -> None:
    """Give ``path`` to the configured key group, warning when unprivileged.

    OpenWEC runs as uid/gid ``WELC_TLS_KEY_GID`` (default 1000) and must be
    able to read the server key.  Tests and local development usually run as
    an unprivileged user; that is not fatal, only worth a warning.
    """
    gid = int(settings.tls_key_gid or 0)
    if gid <= 0:
        return
    try:
        os.chown(path, -1, gid)
    except PermissionError:
        logger.warning(
            "TLS: not privileged to set group %d on %s; OpenWEC may be unable "
            "to read this key",
            gid,
            path,
        )
    except OSError as exc:
        logger.warning("TLS: could not set group %d on %s: %s", gid, path, exc)


def _enforce_key_permissions(path: Path) -> None:
    """Idempotently set private-key mode 0640 and the configured group."""
    if not path.is_file():
        return
    try:
        os.chmod(path, 0o640)
    except PermissionError:
        logger.warning("TLS: not privileged to set mode 0640 on %s", path)
    except OSError as exc:
        logger.warning("TLS: could not set mode 0640 on %s: %s", path, exc)
    _apply_key_group(path)


def _restrict_to_owner(path: Path) -> None:
    """Idempotently make a private key readable by its owner only (0600)."""
    if not path.is_file():
        return
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.warning("TLS: could not set mode 0600 on %s: %s", path, exc)


def _write(path: Path, data: bytes, mode: int, *, gid: bool = False) -> None:
    """Atomically write ``data`` with the requested permissions.

    The temporary file is created with ``mode`` already applied, so a key is
    never readable by others between creation and the final rename, even in
    the certificate directory OpenWEC shares.  ``gid=True`` also assigns the
    file to ``settings.tls_key_gid`` (the server key only) so a containerised
    OpenWEC can read it.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    if gid:
        _apply_key_group(tmp)
    os.replace(tmp, path)


def _pem_key(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _address():
    """The configured collector address, or None when unset or invalid.

    An invalid address stops the collector at startup (app.endpoint), so here
    it only means there are no client-facing names to add.
    """
    try:
        return configured_address()
    except ValueError:
        return None


def _expected_common_name() -> str:
    """CN of the server certificate: the public host, else WELC_HOSTNAME."""
    address = _address()
    if address is not None:
        return address.http.host
    return (settings.hostname or "eventhorizon").strip()


def _not_after(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=timezone.utc)  # pragma: no cover - old cryptography


def _expiry_reason(cert: x509.Certificate) -> str:
    """Why ``cert`` needs reissuing for its age, or '' when it does not."""
    not_after = _not_after(cert)
    if not_after - datetime.now(timezone.utc) <= timedelta(days=RENEW_BEFORE_DAYS):
        return f"expires {_iso_utc(not_after)}"
    return ""


def server_expiry_warning() -> str:
    """A log warning when the server certificate is in the renewal window, else ''.

    In auto mode the daily check renews it first, so this only fires when
    renewal failed.  In provided mode the collector cannot renew it.
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_paths()["cert"].read_bytes())
    except (OSError, ValueError):
        return ""
    not_after = _not_after(cert)
    days = (not_after - datetime.now(timezone.utc)).days
    if days > RENEW_BEFORE_DAYS:
        return ""
    expires = f"TLS: the server certificate expires {_iso_utc(not_after)} ({days} days left)"
    if _mode() == "provided":
        return (
            f"{expires}. WELC_TLS_MODE=provided: replace server-cert.pem and server-key.pem; "
            "the collector loads them at its next daily check or restart, and OpenWEC follows."
        )
    return f"{expires} and was not renewed; see the TLS errors above."


def _san_string(value: str) -> str:
    """Render one SAN value as ``IP:<addr>`` or ``DNS:<name>``."""
    value = (value or "").strip()
    try:
        return f"IP:{ipaddress.ip_address(value)}"
    except ValueError:
        return f"DNS:{value}"


def _required_san_strings() -> list[str]:
    """SANs the server certificate must contain, in stable order.

    The names clients are told to use (the host of WELC_PUBLIC_URL and the WEF
    host), WELC_HOSTNAME for deployments that address the collector by it,
    localhost for in-container checks, and WELC_TLS_EXTRA_SANS.  Container
    addresses are deliberately absent: clients cannot reach them, and they
    change whenever a container is recreated.
    """
    required: list[str] = []

    address = _address()
    if address is not None:
        required.append(_san_string(address.http.host))
        required.append(_san_string(address.wef_host))

    host = (settings.hostname or "").strip()
    if host:
        required.append(_san_string(host))
    required.append("DNS:localhost")
    required.append("IP:127.0.0.1")

    for extra in (settings.tls_extra_sans or "").split(","):
        if extra.strip():
            required.append(_san_string(extra))

    # De-duplicate while preserving order.
    seen: set[str] = set()
    unique: list[str] = []
    for item in required:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def parse_name_constraints(value) -> list[str]:
    """Parse and validate DNS name-constraint entries.

    Accepts the comma-separated environment value (``str``) or a list of
    names (the reissue API).  DNS syntax only: IP addresses are refused with
    an explicit message because Windows does not reliably enforce IP name
    constraints and the collector issues DNS names.  Returns lower-cased,
    de-duplicated names in their original order.
    """
    if isinstance(value, str):
        entries = value.split(",")
    elif isinstance(value, (list, tuple)):
        entries = list(value)
    elif value is None:
        entries = []
    else:
        raise ValueError("CA name constraints must be a comma-separated string or a list of DNS names")

    names: list[str] = []
    seen: set[str] = set()
    for raw in entries:
        if not isinstance(raw, str):
            raise ValueError("each CA name constraint must be a DNS name string")
        text = raw.strip()
        if not text:
            continue
        try:
            ipaddress.ip_address(text)
        except ValueError:
            pass
        else:
            raise ValueError(
                f"CA name constraint {text!r} is an IP address; name constraints are DNS-only "
                "(use DNS names, not IP addresses)"
            )
        name = text.lower()
        if (
            name.startswith(".")
            or name.endswith(".")
            or len(name) > 253
            or not all(_DNS_LABEL.fullmatch(label) for label in name.split("."))
        ):
            raise ValueError(
                f"CA name constraint {text!r} is not a valid DNS name "
                "(letters, digits and hyphens in labels, dots between labels)"
            )
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names


def required_dns_sans() -> list[str]:
    """The DNS names the server certificate must carry, without the IP:SANs."""
    names: list[str] = []
    for item in _required_san_strings():
        kind, _, value = item.partition(":")
        if kind == "DNS":
            names.append(value)
    return names


def _dns_name_covered(name: str, constraints: list[str]) -> bool:
    """True when ``name`` equals or is a subdomain of a permitted DNS subtree."""
    candidate = name.strip().rstrip(".").lower()
    for constraint in constraints:
        allowed = constraint.strip().rstrip(".").lower()
        if allowed and (candidate == allowed or candidate.endswith("." + allowed)):
            return True
    return False


def uncovered_required_dns_sans(constraints: list[str]) -> list[str]:
    """Required server DNS SANs not covered by ``constraints``."""
    return [name for name in required_dns_sans() if not _dns_name_covered(name, constraints)]


def validate_ca_scope(domains) -> list[str]:
    """Validate a requested CA scope and the server names it must cover."""
    parsed = parse_name_constraints(domains)
    if not parsed:
        raise ValueError("CA name constraints need at least one permitted DNS name")
    missing = uncovered_required_dns_sans(parsed)
    if missing:
        raise ValueError(
            "the requested CA name constraints do not cover these required server DNS names: "
            + ", ".join(missing)
            + " (include them in the permitted list, or add them to the server certificate names first)"
        )
    return parsed


def cert_name_constraints(cert: x509.Certificate) -> list[str] | None:
    """Permitted DNS names of a certificate's NameConstraints, or None.

    None means the certificate carries no NameConstraints extension at all.
    """
    try:
        extension = cert.extensions.get_extension_for_class(x509.NameConstraints)
    except x509.ExtensionNotFound:
        return None
    permitted = extension.value.permitted_subtrees
    names: list[str] = []
    if permitted:
        for name in permitted:
            if isinstance(name, x509.DNSName):
                names.append(name.value)
    return names


def _subject_alt_names() -> list[x509.GeneralName]:
    names: list[x509.GeneralName] = []
    for item in _required_san_strings():
        kind, _, value = item.partition(":")
        if kind == "IP":
            names.append(x509.IPAddress(ipaddress.ip_address(value)))
        else:
            names.append(x509.DNSName(value))
    return names


def _san_key(value: str) -> tuple[str, str]:
    """Comparison key for a SAN string (DNS names are case-insensitive)."""
    kind, _, rest = value.partition(":")
    if kind == "IP":
        try:
            return ("IP", str(ipaddress.ip_address(rest)))
        except ValueError:
            return ("IP", rest)
    return ("DNS", rest.strip().rstrip(".").lower())


def _cert_common_name(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else ""


def _missing_required_sans(cert: x509.Certificate) -> list[str]:
    """Required SANs absent from ``cert`` (plus a CN marker on mismatch)."""
    present = {_san_key(value) for value in _san_strings(cert)}
    missing = [
        required
        for required in _required_san_strings()
        if _san_key(required) not in present
    ]

    expected_cn = _expected_common_name()
    actual_cn = _cert_common_name(cert)
    if actual_cn != expected_cn:
        missing.append(f"CN:{actual_cn or '(none)'}->{expected_cn}")
    return missing


def _build_ca(common_name: str, constraints: list[str] | None = None):
    """Build a CA key and self-signed certificate; constraints are DNS-only."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )
    if constraints:
        builder = builder.add_extension(
            x509.NameConstraints(
                permitted_subtrees=[x509.DNSName(name) for name in constraints],
                excluded_subtrees=None,
            ),
            critical=True,
        )
    return key, builder.sign(key, hashes.SHA256())


def _generate_ca(
    ca_path: Path, ca_key_path: Path, constraints: list[str] | None = None
) -> None:
    logger.info(
        "TLS: generating collector CA (RSA-4096, %d years%s)",
        CA_VALIDITY_DAYS // 365,
        f", DNS constraints: {', '.join(constraints)}" if constraints else "",
    )
    key, cert = _build_ca(CA_COMMON_NAME, constraints)
    # Owner-only: the CA key signs server certificates, which only the
    # backend does.  OpenWEC shares the certificate directory but needs just
    # ca.pem and the server key, so the CA key gets no group access.
    _write(ca_key_path, _pem_key(key), 0o600)
    _write(ca_path, _pem_cert(cert), 0o644)


def _generate_client_ca(client_ca_path: Path, client_ca_key_path: Path) -> None:
    logger.info(
        "TLS: generating collector client CA (RSA-4096, %d years, unconstrained)",
        CA_VALIDITY_DAYS // 365,
    )
    key, cert = _build_ca(CA_CLIENT_COMMON_NAME, None)
    _write(client_ca_key_path, _pem_key(key), 0o600)
    _write(client_ca_path, _pem_cert(cert), 0o644)


def _build_server_cert(ca_cert: x509.Certificate, ca_key):
    """Build the server key and leaf; refuse a leaf outside the CA's constraints."""
    constraints = cert_name_constraints(ca_cert)
    if constraints is not None:
        missing = uncovered_required_dns_sans(constraints)
        if missing:
            raise ValueError(
                "the collector CA's name constraints do not cover these required server DNS names: "
                + ", ".join(missing)
                + " (permitted: "
                + (", ".join(constraints) if constraints else "none")
                + ")"
            )
    common_name = _expected_common_name()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=SERVER_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(_subject_alt_names()),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _generate_server_cert(
    cert_path: Path, key_path: Path, ca_path: Path, ca_key_path: Path
) -> None:
    logger.info("TLS: generating server certificate for %r", _expected_common_name())
    ca_cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    key, cert = _build_server_cert(ca_cert, ca_key)
    # OpenWEC (uid/gid 1000) must read this key: 0640 root:<key gid>.
    _write(key_path, _pem_key(key), 0o640, gid=True)
    _write(cert_path, _pem_cert(cert), 0o644)


def _warn_legacy_single_ca(ca_path: Path, client_ca_path: Path) -> None:
    key = str(ca_path)
    if key in _LEGACY_WARNED:
        return
    _LEGACY_WARNED.add(key)
    state = "unconstrained"
    try:
        existing = x509.load_pem_x509_certificate(ca_path.read_bytes())
        constraints = cert_name_constraints(existing)
        if constraints:
            state = f"constraints: {', '.join(constraints)}"
    except Exception:  # noqa: BLE001 - the warning is best-effort
        pass
    logger.warning(
        "TLS: legacy single-CA mode: %s is missing; client certificates are signed by %s (%s). "
        "Generate both CAs with POST /api/v1/config/tls/ca-scope while no computers are enrolled.",
        client_ca_path,
        ca_path,
        state,
    )


def _warn_requested_constraints(ca_path: Path, requested: list[str]) -> None:
    if not requested:
        return
    try:
        existing = x509.load_pem_x509_certificate(ca_path.read_bytes())
    except Exception:  # noqa: BLE001 - reported by the server-cert step if it matters
        return
    actual = cert_name_constraints(existing)
    if actual is not None and sorted(actual) == sorted(requested):
        return
    current = "none" if not actual else ", ".join(actual)
    logger.warning(
        "TLS: WELC_TLS_CA_NAME_CONSTRAINTS=%s is not applied to the existing CA at %s "
        "(current constraints: %s); an existing CA is never rotated. Reissue it with "
        "POST /api/v1/config/tls/ca-scope while no computers are enrolled.",
        ", ".join(requested),
        ca_path,
        current,
    )


def _ensure_auto(paths: dict[str, Path]) -> dict:
    cert_path = paths["cert"]
    key_path = paths["key"]
    ca_path = paths["ca"]
    ca_key_path = paths["ca_key"]
    client_ca_path = paths["client_ca"]
    client_ca_key_path = paths["client_ca_key"]

    ca_generated = False
    client_ca_generated = False
    server_generated = False
    server_missing: list[str] = []

    server_files = cert_path.is_file() and key_path.is_file()
    if server_files:
        try:
            existing = x509.load_pem_x509_certificate(cert_path.read_bytes())
        except Exception as exc:  # noqa: BLE001 - a corrupt PEM gets replaced
            server_missing = [f"unparseable certificate ({exc})"]
        else:
            server_missing = _missing_required_sans(existing)
            expiry = _expiry_reason(existing)
            if expiry:
                server_missing.append(expiry)

    need_server = not server_files or bool(server_missing)

    if ca_path.is_file() and not ca_key_path.is_file() and need_server:
        raise RuntimeError(
            f"CA certificate exists at {ca_path} but its private key is missing at "
            f"{ca_key_path}; cannot sign a server certificate. Restore the key or "
            "remove the CA certificate to generate a new CA."
        )

    requested_constraints = parse_name_constraints(settings.tls_ca_name_constraints or "")

    if not ca_path.is_file():
        # Fresh auto install: generate both CAs.  Validate the requested scope
        # against the server names before writing anything.
        if requested_constraints:
            missing = uncovered_required_dns_sans(requested_constraints)
            if missing:
                raise ValueError(
                    "the requested CA name constraints do not cover these required server DNS names: "
                    + ", ".join(missing)
                    + " (permitted: "
                    + (", ".join(requested_constraints) if requested_constraints else "none")
                    + ")"
                )
        # Generate the key first so a crash between writes leaves us without a
        # CA cert and we can retry cleanly on the next boot.
        _generate_ca(ca_path, ca_key_path, requested_constraints or None)
        ca_generated = True
        _generate_client_ca(client_ca_path, client_ca_key_path)
        client_ca_generated = True
        _LEGACY_WARNED.discard(str(ca_path))
    else:
        # An existing CA is never rotated; a changed env setting is only a
        # warning.  Reissue is the explicit, gated path.
        _warn_requested_constraints(ca_path, requested_constraints)

    if need_server:
        if server_files and server_missing:
            # The CA is never rotated by this path; only the server leaf is.
            logger.info(
                "TLS: regenerating server certificate (%s)",
                ", ".join(server_missing),
            )
        _generate_server_cert(cert_path, key_path, ca_path, ca_key_path)
        server_generated = True

    split = client_ca_path.is_file()
    if not split and ca_path.is_file():
        _warn_legacy_single_ca(ca_path, client_ca_path)

    # Re-apply permissions on every pass, not only after generation.  The
    # server key must stay readable by OpenWEC (0640 + group).  The CA keys are
    # tightened to owner-only, which also corrects releases that wrote them
    # group-readable for OpenWEC.
    _enforce_key_permissions(key_path)
    _restrict_to_owner(ca_key_path)
    _restrict_to_owner(client_ca_key_path)

    return {
        "enabled": True,
        "mode": "auto",
        "generated_now": ca_generated or client_ca_generated or server_generated,
        "ca_generated": ca_generated,
        "client_ca_generated": client_ca_generated,
        "server_generated": server_generated,
        "split": split,
        "cert_path": str(cert_path),
        "key_path": str(key_path),
        "ca_path": str(ca_path),
        "ca_key_path": str(ca_key_path),
        "client_ca_path": str(client_ca_path),
        "client_ca_key_path": str(client_ca_key_path),
    }


def ensure_certs() -> dict:
    """Ensure TLS material exists; idempotent and safe to call concurrently."""
    mode = _mode()
    paths = cert_paths()

    if mode == "off":
        return {"enabled": False, "mode": "off"}

    if mode == "provided":
        missing = [
            str(paths[key])
            for key in ("cert", "key", "ca")
            if not paths[key].is_file()
        ]
        if missing:
            raise RuntimeError(
                "WELC_TLS_MODE=provided but these required files are missing: "
                + ", ".join(missing)
            )
        return {
            "enabled": True,
            "mode": "provided",
            "generated_now": False,
            "ca_generated": False,
            "client_ca_generated": False,
            "server_generated": False,
            "split": paths["client_ca"].is_file(),
            "cert_path": str(paths["cert"]),
            "key_path": str(paths["key"]),
            "ca_path": str(paths["ca"]),
            "ca_key_path": str(paths["ca_key"]),
            "client_ca_path": str(paths["client_ca"]),
            "client_ca_key_path": str(paths["client_ca_key"]),
        }

    with _GEN_LOCK:
        return _ensure_auto(paths)


# --- The OpenWEC file set ---------------------------------------------------
#
# OpenWEC gets copies of exactly the files it needs in <cert_dir>/openwec/,
# which compose mounts read-only at /certs in its container, so the CA private
# key never exists there.  The directory is created once and never replaced: a
# bind mount pins the directory, so a replacement would hide every later
# update.  Files are written atomically and only when their bytes change, with
# `generation` (a digest of the other published files) last.  openwecd loads certificates
# only at startup, so the OpenWEC entrypoint restarts it when `generation`
# changes.  The top-level files and their modes are never touched: a previous
# build, which mounts the whole directory, keeps working after a rollback.

OPENWEC_DIR = "openwec"
GENERATION_FILE = "generation"
# Published name, source (see _openwec_sources), mode, assign the key group.
_OPENWEC_FILES = (
    ("ca.pem", "ca", 0o644, False),
    ("client-ca.pem", "client_ca", 0o644, False),
    ("server-cert.pem", "cert", 0o644, False),
    ("server-key.pem", "key", 0o640, True),
    (WEF_HOSTNAME_FILE, "wef_hostname", 0o644, False),
)


def openwec_dir() -> Path:
    return Path(settings.cert_dir) / OPENWEC_DIR


def _openwec_sources() -> dict[str, Path]:
    paths = cert_paths()
    # OpenWEC verifies WEF client certificates.  In split mode that is the
    # separate client CA; in legacy single-CA mode the server CA signs client
    # certificates too, so publish the same certificate under the name the
    # OpenWEC configuration expects.
    client_ca = paths["client_ca"] if paths["client_ca"].is_file() else paths["ca"]
    return {
        "ca": paths["ca"],
        "client_ca": client_ca,
        "cert": paths["cert"],
        "key": paths["key"],
        "wef_hostname": Path(settings.cert_dir) / WEF_HOSTNAME_FILE,
    }


def _read_if_present(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _ensure_dir(target: Path) -> None:
    """Create a publish directory once; an existing one is used as it is."""
    if target.is_dir():
        return
    try:
        target.mkdir(mode=0o755)
        os.chmod(target, 0o755)
    except FileExistsError:
        if not target.is_dir():
            raise


def _sync_file(path: Path, data: bytes | None, mode: int, *, gid: bool = False) -> bool:
    """Make ``path`` hold ``data`` (None: absent); True when it changed."""
    if data is None:
        if path.exists():
            path.unlink()
            return True
        return False
    if _read_if_present(path) == data:
        return False
    _write(path, data, mode, gid=gid)
    return True


def _pair_problem(cert_pem: bytes, key_pem: bytes) -> str:
    """Why this certificate and key cannot be served together, or ''."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        key = serialization.load_pem_private_key(key_pem, password=None)
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        return f"the server certificate or key is unreadable ({exc})"
    der, spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    if cert.public_key().public_bytes(der, spki) != key.public_key().public_bytes(der, spki):
        return "the server certificate does not match the server key"
    return ""


def _generation(contents: dict[str, bytes | None]) -> bytes:
    digest = hashlib.sha256()
    for name, *_ in _OPENWEC_FILES:
        data = contents[name]
        digest.update(name.encode("ascii") + b"\0")
        digest.update(b"absent" if data is None else str(len(data)).encode("ascii") + b"\0" + data)
        digest.update(b"\0")
    return (digest.hexdigest() + "\n").encode("ascii")


def publish_openwec_files() -> dict:
    """Mirror OpenWEC's files into <cert_dir>/openwec/; never raises.

    A source file that is absent is removed from the copy too, so OpenWEC
    refuses to start rather than serve stale material (the WEF host is
    removed on purpose when WELC_PUBLIC_URL is unset).  A server certificate
    that does not match its key is not published: OpenWEC keeps the pair it
    has instead of restarting onto one it cannot serve.

    Returns ``{"changed": bool, "generation": str, "error": str}``.
    """
    target = openwec_dir()
    sources = _openwec_sources()
    with _GEN_LOCK:
        try:
            contents = {
                name: _read_if_present(sources[source]) for name, source, _, _ in _OPENWEC_FILES
            }
            cert, key = contents["server-cert.pem"], contents["server-key.pem"]
            if cert is not None and key is not None:
                problem = _pair_problem(cert, key)
                if problem:
                    logger.warning(
                        "TLS: not publishing to %s: %s; OpenWEC keeps its current files",
                        target, problem,
                    )
                    return {"changed": False, "generation": "", "error": problem}
            _ensure_dir(target)
            changed = False
            for name, _, mode, gid in _OPENWEC_FILES:
                changed |= _sync_file(target / name, contents[name], mode, gid=gid)
            generation = _generation(contents)
            generation_path = target / GENERATION_FILE
            if _read_if_present(generation_path) != generation:
                _write(generation_path, generation, 0o644)
                changed = True
        except OSError as exc:
            logger.error("TLS: could not publish OpenWEC's files to %s: %s", target, exc)
            return {"changed": False, "generation": "", "error": str(exc)}
    text = generation.decode("ascii").strip()
    if changed:
        logger.info("TLS: published OpenWEC's files to %s (generation %s)", target, text[:12])
    return {"changed": changed, "generation": text, "error": ""}


# The bridge verifies the collector against the CA when WELC_WEB_TLS is on.
# It gets a directory holding only the CA certificate: a single-file mount
# would pin the old file after a replacement, and Docker turns a missing
# single-file source into a directory.
BRIDGE_DIR = "bridge"


def publish_bridge_ca() -> dict:
    """Mirror ca.pem into <cert_dir>/bridge/; never raises."""
    target = Path(settings.cert_dir) / BRIDGE_DIR
    with _GEN_LOCK:
        try:
            data = _read_if_present(cert_paths()["ca"])
            _ensure_dir(target)
            changed = _sync_file(target / "ca.pem", data, 0o644)
        except OSError as exc:
            logger.error("TLS: could not publish the CA certificate to %s: %s", target, exc)
            return {"changed": False, "error": str(exc)}
    if changed:
        logger.info("TLS: published the CA certificate for the bridge to %s", target)
    return {"changed": changed, "error": ""}


# --- The HTTPS listener -------------------------------------------------------


def _summary(pem: bytes) -> dict:
    cert = x509.load_pem_x509_certificate(pem)
    not_after = _not_after(cert)
    return {"sha256": _fingerprint(cert), "not_after": _iso_utc(not_after), "expires": not_after}


def register_listener(context: ssl.SSLContext, cert_path, key_path) -> None:
    """Remember the HTTPS listener's context so a renewal can be loaded into it."""
    cert_path, key_path = Path(cert_path), Path(key_path)
    _LISTENER.update(
        context=context, cert=cert_path, key=key_path, loaded=_summary(cert_path.read_bytes())
    )


def listener_certificate() -> dict | None:
    """``sha256`` and ``not_after`` of the certificate the HTTPS listener serves."""
    loaded = _LISTENER["loaded"]
    if loaded is None:
        return None
    return {"sha256": loaded["sha256"], "not_after": loaded["not_after"]}


def reload_listener() -> bool:
    """Load the server certificate on disk into the HTTPS listener if it changed.

    The listener's SSL context is updated in place, so new connections get the
    new certificate without a restart.  A certificate that does not match its
    key is not loaded (that would break every handshake); the listener keeps
    what it serves.  Returns True when the listener serves a new certificate.
    """
    context = _LISTENER["context"]
    if context is None:
        return False
    cert_path, key_path = _LISTENER["cert"], _LISTENER["key"]
    with _GEN_LOCK:
        cert_pem, key_pem = cert_path.read_bytes(), key_path.read_bytes()
        summary = _summary(cert_pem)
        if summary["sha256"] == _LISTENER["loaded"]["sha256"]:
            return False
        problem = _pair_problem(cert_pem, key_pem)
        if problem:
            logger.warning("TLS: the HTTPS listener keeps its current certificate: %s", problem)
            return False
        context.load_cert_chain(cert_path, key_path)
        _LISTENER["loaded"] = summary
    logger.info(
        "TLS: the HTTPS listener now serves the new certificate (sha256 %s, expires %s)",
        summary["sha256"], summary["not_after"],
    )
    return True


def certificate_pass() -> dict:
    """The certificate work done at startup and then daily; never raises.

    Auto mode renews the server certificate inside its renewal window; any
    mode warns when it is close to expiry.  A new certificate on disk is then
    loaded into the HTTPS listener and published for OpenWEC (which restarts
    on it) and for the bridge.
    """
    renewed = False
    if _mode() == "auto":
        try:
            renewed = bool(ensure_certs().get("server_generated"))
        except Exception as exc:  # noqa: BLE001 - reported; the pass goes on
            logger.error("TLS: could not renew the server certificate: %s", exc)
    warning = server_expiry_warning()
    if warning:
        logger.warning(warning)
    try:
        reloaded = reload_listener()
    except Exception as exc:  # noqa: BLE001 - the listener keeps what it serves
        logger.error("TLS: could not reload the HTTPS listener: %s", exc)
        reloaded = False
    return {
        "renewed": renewed,
        "listener_reloaded": reloaded,
        "openwec": publish_openwec_files(),
        "bridge": publish_bridge_ca(),
    }


def _days_left(expires: datetime) -> int:
    return (expires - datetime.now(timezone.utc)).days


def expiry_summary() -> dict:
    """Expiry of the server certificate and the CA, with days left; never raises.

    The server figure is the earlier of the file on disk (OpenWEC's copy
    follows it) and the certificate the HTTPS listener actually serves.
    """
    result = {
        "server_not_after": None, "server_days_left": None,
        "ca_not_after": None, "ca_days_left": None,
    }
    if _mode() == "off":
        return result
    paths = cert_paths()
    candidates = []
    try:
        candidates.append(_not_after(x509.load_pem_x509_certificate(paths["cert"].read_bytes())))
    except (OSError, ValueError):
        pass
    if _LISTENER["loaded"] is not None:
        candidates.append(_LISTENER["loaded"]["expires"])
    if candidates:
        earliest = min(candidates)
        result.update(server_not_after=_iso_utc(earliest), server_days_left=_days_left(earliest))
    try:
        ca_expires = _not_after(x509.load_pem_x509_certificate(paths["ca"].read_bytes()))
    except (OSError, ValueError):
        pass
    else:
        result.update(ca_not_after=_iso_utc(ca_expires), ca_days_left=_days_left(ca_expires))
    return result


def _fingerprint(cert: x509.Certificate) -> str:
    digest = cert.fingerprint(hashes.SHA256())
    return ":".join(f"{byte:02X}" for byte in digest)


def _fingerprint_sha1(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA1()).hex().upper()


def _cert_is_constrained(cert: x509.Certificate) -> bool:
    """True when the cert itself, or the collector CA that issued it, is constrained."""
    if cert_name_constraints(cert) is not None:
        return True
    try:
        ca = x509.load_pem_x509_certificate(cert_paths()["ca"].read_bytes())
    except (OSError, ValueError):
        return False
    if cert.issuer != ca.subject:
        return False
    return cert_name_constraints(ca) is not None


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:  # pragma: no cover - old cryptography releases
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _san_strings(cert: x509.Certificate) -> list[str]:
    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    values = []
    for name in extension.value:
        if isinstance(name, x509.DNSName):
            values.append(f"DNS:{name.value}")
        elif isinstance(name, x509.IPAddress):
            values.append(f"IP:{name.value}")
        elif isinstance(name, x509.RFC822Name):
            values.append(f"email:{name.value}")
        elif isinstance(name, x509.UniformResourceIdentifier):
            values.append(f"URI:{name.value}")
        else:
            values.append(str(name))
    return values


def cert_info(path) -> dict:
    """Parse a PEM certificate into the fields exposed by /config/tls."""
    cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    if hasattr(cert, "not_valid_before_utc"):
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    else:  # pragma: no cover - cryptography < 42
        not_before = cert.not_valid_before
        not_after = cert.not_valid_after
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "san": _san_strings(cert),
        "not_before": _iso_utc(not_before),
        "not_after": _iso_utc(not_after),
        "sha256": _fingerprint(cert),
        "constrained": _cert_is_constrained(cert),
    }


def _stat_signature(path: Path) -> tuple:
    try:
        st = path.stat()
        return (str(path), st.st_mtime_ns, st.st_size)
    except OSError:
        return (str(path), None, None)


def _live_fields(value: dict) -> dict:
    """Add what changes while the files do not: days left, the listener."""
    result = copy.deepcopy(value)
    for block in ("server", "ca"):
        expires = datetime.strptime(result[block]["not_after"], "%Y-%m-%dT%H:%M:%SZ")
        result[block]["days_left"] = _days_left(expires.replace(tzinfo=timezone.utc))
    listener = listener_certificate()
    if listener is not None:
        listener["days_left"] = _days_left(_LISTENER["loaded"]["expires"])
        result["web_listener"] = listener
    return result


def tls_status() -> dict:
    """Describe the TLS material on disk for /config/tls.  Never raises.

    Read-only: certificates are issued at startup and by the daily check
    (certificate_pass), never as a side effect of a request.  The daily check
    also loads a new certificate into the HTTPS listener and publishes it for
    OpenWEC; ``web_listener`` reports what the HTTPS listener actually serves.
    """
    mode = _mode()
    if mode == "off":
        return {"enabled": False, "mode": mode}
    paths = cert_paths()
    if not (paths["cert"].is_file() and paths["ca"].is_file()):
        return {
            "enabled": False,
            "mode": mode,
            "error": "TLS material is missing; restart the collector to issue it",
        }

    cache_key = (
        mode,
        _stat_signature(paths["cert"]),
        _stat_signature(paths["ca"]),
        _stat_signature(paths["client_ca"]),
    )
    cached = _STATUS_CACHE.get("value")
    if cached is not None and _STATUS_CACHE.get("key") == cache_key:
        return _live_fields(cached)

    try:
        server = cert_info(paths["cert"])
        ca = cert_info(paths["ca"])
        ca_cert = x509.load_pem_x509_certificate(paths["ca"].read_bytes())
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not parse TLS certificates: %s", exc)
        return {"enabled": False, "mode": mode, "error": str(exc)}

    split = paths["client_ca"].is_file()
    client_sha1 = _fingerprint_sha1(ca_cert)
    client_sha256 = ca["sha256"]
    if split:
        try:
            client_cert = x509.load_pem_x509_certificate(paths["client_ca"].read_bytes())
        except Exception as exc:  # noqa: BLE001 - the readout must not break
            logger.warning("Could not parse the client CA certificate: %s", exc)
            client_sha1 = None
            client_sha256 = None
        else:
            client_sha1 = _fingerprint_sha1(client_cert)
            client_sha256 = _fingerprint(client_cert)

    value = {
        "enabled": True,
        "mode": mode,
        "server": server,
        "ca": {
            "subject": ca["subject"],
            "sha256": ca["sha256"],
            "not_after": ca["not_after"],
            "pem_url": "/api/v1/config/ca-cert",
            "constraints": cert_name_constraints(ca_cert),
            "split": split,
            "client_sha1": client_sha1,
            "client_sha256": client_sha256,
        },
        "fingerprint_format": "sha256-colon-hex",
    }
    _STATUS_CACHE["key"] = cache_key
    _STATUS_CACHE["value"] = value
    return _live_fields(value)


def reissue_ca_scope(domains) -> dict:
    """Replace the server CA, client CA and server leaf with a new DNS scope.

    Only meaningful in auto mode while nothing has trusted the old CA (the
    API gates that).  All new material is built and validated before any file
    is replaced.  Returns the new CA readout and whether a listener restart is
    needed.
    """
    parsed = validate_ca_scope(domains)
    paths = cert_paths()
    with _GEN_LOCK:
        server_key, server_ca = _build_ca(CA_COMMON_NAME, parsed)
        client_key, client_ca = _build_ca(CA_CLIENT_COMMON_NAME, None)
        leaf_key, leaf_cert = _build_server_cert(server_ca, server_key)
        _write(paths["ca_key"], _pem_key(server_key), 0o600)
        _write(paths["ca"], _pem_cert(server_ca), 0o644)
        _write(paths["client_ca_key"], _pem_key(client_key), 0o600)
        _write(paths["client_ca"], _pem_cert(client_ca), 0o644)
        _write(paths["key"], _pem_key(leaf_key), 0o640, gid=True)
        _write(paths["cert"], _pem_cert(leaf_cert), 0o644)
        _enforce_key_permissions(paths["key"])
        _restrict_to_owner(paths["ca_key"])
        _restrict_to_owner(paths["client_ca_key"])
        _LEGACY_WARNED.discard(str(paths["ca"]))
        _STATUS_CACHE.update(key=None, value=None)

    openwec_result = publish_openwec_files()
    bridge_result = publish_bridge_ca()
    try:
        listener_reloaded = reload_listener()
    except Exception as exc:  # noqa: BLE001 - reported as restart_required
        logger.error("TLS: could not reload the HTTPS listener after reissuing the CA: %s", exc)
        listener_reloaded = False
    restart_required = bool(settings.web_tls and not listener_reloaded)
    logger.info(
        "TLS: reissued the collector CA with DNS constraints: %s (client CA split, listener_reloaded=%s)",
        ", ".join(parsed),
        listener_reloaded,
    )
    status = tls_status()
    return {
        "restart_required": restart_required,
        "listener_reloaded": listener_reloaded,
        "ca": status.get("ca"),
        "server": status.get("server"),
        "openwec": openwec_result,
        "bridge": bridge_result,
    }
