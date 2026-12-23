"""Issue per-machine client certificates for Windows Event Forwarding.

OpenWEC's TLS collector authenticates clients with mutual TLS: a Windows
machine must present a certificate signed by the client CA.  Auto mode uses a
separate, unconstrained client CA (``client-ca.pem``) that only OpenWEC trusts;
the server CA that guests install as a root is a different certificate.  A
legacy single-CA directory (``client-ca.pem`` absent) signs client certificates
with the server CA, exactly as earlier releases did.

Design notes:

* The CA private key is only read.  Nothing in the certificate directory is
  created or modified, and a serial file (``ca.srl``) is never touched:
  serial numbers are random 128-bit values.
* The client private key and PFX exist only in memory and are returned to the
  caller.  Callers must not log them.
* The leaf is deliberately a client certificate: ``CA:FALSE``,
  ``digitalSignature``/``keyEncipherment``, and ``clientAuth`` EKU.  OpenWEC
  rejects certificates without the clientAuth EKU.
"""
from __future__ import annotations

import base64
import secrets
import string
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app import tlsutil

CLIENT_VALIDITY_DAYS = 825
PASSWORD_LENGTH = 24

# Alphanumeric only: the password is pasted into PowerShell and stored in a
# plain text file next to the PFX, so avoid characters that invite quoting
# accidents.
_PASSWORD_ALPHABET = string.ascii_letters + string.digits


def _load_client_ca_cert() -> x509.Certificate:
    ca_path = tlsutil.client_ca_paths()["cert"]
    if not ca_path.is_file():
        raise FileNotFoundError(f"CA certificate not found: {ca_path}")
    return x509.load_pem_x509_certificate(ca_path.read_bytes())


def _load_ca() -> tuple[x509.Certificate, object]:
    """Return (client CA certificate, client CA private key) for signing."""
    paths = tlsutil.client_ca_paths()
    ca_path = paths["cert"]
    key_path = paths["key"]
    if not ca_path.is_file():
        raise FileNotFoundError(f"CA certificate not found: {ca_path}")
    if not key_path.is_file():
        raise FileNotFoundError(f"CA private key not found: {key_path}")
    ca_cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
    try:
        ca_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except TypeError as exc:
        raise ValueError(
            f"CA private key {key_path} is encrypted; WEF client certificate "
            "issuance requires an unencrypted key"
        ) from exc
    return ca_cert, ca_key


def _hex_upper(digest: bytes) -> str:
    """Uppercase hex without separators (Windows thumbprint / IssuerCA form)."""
    return digest.hex().upper()


def _colon_hex(digest: bytes) -> str:
    """Uppercase colon-separated hex (certificate fingerprint display form)."""
    return ":".join(f"{byte:02X}" for byte in digest)


def ca_fingerprints() -> dict:
    """Fingerprints of the server trust CA and the client (issuer) CA.

    ``sha1``/``sha256`` identify the server CA served by ``/config/ca-cert``
    and trusted in the Windows Root store.  ``client_sha1``/``client_sha256``
    identify the CA that signs WEF client certificates and whose SHA-1 is the
    SubscriptionManager ``IssuerCA``.  In legacy single-CA mode both pairs are
    the same certificate.
    """
    server_path = tlsutil.cert_paths()["ca"]
    if not server_path.is_file():
        raise FileNotFoundError(f"CA certificate not found: {server_path}")
    server_cert = x509.load_pem_x509_certificate(server_path.read_bytes())
    client_cert = _load_client_ca_cert()
    return {
        "sha1": _hex_upper(server_cert.fingerprint(hashes.SHA1())),
        "sha256": _colon_hex(server_cert.fingerprint(hashes.SHA256())),
        "client_sha1": _hex_upper(client_cert.fingerprint(hashes.SHA1())),
        "client_sha256": _colon_hex(client_cert.fingerprint(hashes.SHA256())),
    }


def _short_name(hostname: str) -> str:
    return hostname.split(".", 1)[0]


def issue_client_cert(hostname: str) -> dict:
    """Issue a WEF client certificate for ``hostname``.

    ``hostname`` must already be validated by the caller (a plausible DNS
    name).  The certificate CN and SAN carry the FQDN Windows reports; that is
    the identity OpenWEC records for the machine.

    Returns a dict with the base64-encoded PFX and its one-time password.  The
    key and PFX are never written to disk.
    """
    hostname = (hostname or "").strip()
    if not hostname:
        raise ValueError("hostname is required")

    ca_cert, ca_key = _load_ca()

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    # Random serial; never reuse or depend on openssl's ca.srl.
    serial = secrets.randbits(128) or 1

    san_names = [x509.DNSName(hostname)]
    short = _short_name(hostname)
    if short.casefold() != hostname.casefold():
        san_names.append(x509.DNSName(short))

    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
        )
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=CLIENT_VALIDITY_DAYS))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    password = "".join(
        secrets.choice(_PASSWORD_ALPHABET) for _ in range(PASSWORD_LENGTH)
    )
    pfx = pkcs12.serialize_key_and_certificates(
        name=hostname.encode("utf-8"),
        key=key,
        cert=cert,
        cas=[ca_cert],
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        ),
    )

    return {
        "pfx_b64": base64.b64encode(pfx).decode("ascii"),
        "password": password,
        "thumbprint_sha1": _hex_upper(cert.fingerprint(hashes.SHA1())),
        "subject": cert.subject.rfc4514_string(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "ca_sha1": _hex_upper(ca_cert.fingerprint(hashes.SHA1())),
        "ca_sha256": _colon_hex(ca_cert.fingerprint(hashes.SHA256())),
        "hostname": hostname,
    }
