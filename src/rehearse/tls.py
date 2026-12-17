"""Per-run certificate authority for HTTPS interception (needs the optional `cryptography`).

The CA private key lives only in memory and dies with the run. Leaf keys are
written to a file just long enough for ssl.load_cert_chain to read them, then
deleted. Only the CA certificate (public) is written, so the child can trust it.
"""

import datetime
import ipaddress
import os
import ssl
import sys
import tempfile
import threading

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    _AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the environment
    _AVAILABLE = False


def available():
    return _AVAILABLE


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


class CertAuthority:
    def __init__(self, directory, label):
        if not _AVAILABLE:
            raise RuntimeError("cryptography is not installed")
        os.makedirs(directory, exist_ok=True)
        self.directory = directory
        self._key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, ("rehearse throwaway CA " + label)[:64]),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "rehearse (one run only)"),
        ])
        pub = self._key.public_key()
        self._cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(hours=1))
            .not_valid_after(_now() + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
            .sign(self._key, hashes.SHA256())
        )
        self.ca_pem = self._cert.public_bytes(serialization.Encoding.PEM)
        self.ca_cert_path = os.path.join(directory, "rehearse-ca.pem")
        with open(self.ca_cert_path, "wb") as f:
            f.write(self.ca_pem)
        self._lock = threading.Lock()
        self._contexts = {}

    def _leaf(self, host):
        key = ec.generate_private_key(ec.SECP256R1())
        try:
            san = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            san = x509.DNSName(host)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64] or "localhost")]))
            .issuer_name(self._cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(hours=1))
            .not_valid_after(_now() + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()), critical=False)
            .sign(self._key, hashes.SHA256())
        )
        return key, cert

    def server_context(self, host):
        """An SSL server context presenting a certificate for host, signed by this CA."""
        host = host.strip("[]").rstrip(".").lower()
        with self._lock:
            ctx = self._contexts.get(host)
            if ctx is not None:
                return ctx
            key, cert = self._leaf(host)
            fd, path = tempfile.mkstemp(prefix="leaf-", suffix=".pem", dir=self.directory)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(key.private_bytes(serialization.Encoding.PEM,
                                              serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
                    f.write(cert.public_bytes(serialization.Encoding.PEM))
                    f.write(self.ca_pem)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(path)
            finally:
                try:
                    os.remove(path)
                except OSError:
                    pass
            ctx.set_alpn_protocols(["http/1.1"])
            self._contexts[host] = ctx
            return ctx


def system_roots_pem():
    """Best effort: the OS trust store (or certifi) as PEM text, so the child's other TLS keeps working."""
    pem = []
    paths = ssl.get_default_verify_paths()
    for candidate in (os.environ.get("SSL_CERT_FILE"), paths.cafile, paths.openssl_cafile):
        if candidate and os.path.isfile(candidate):
            try:
                with open(candidate, "r", encoding="utf-8", errors="ignore") as f:
                    pem.append(f.read())
                break
            except OSError:
                pass
    if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
        for der, encoding, trust in ssl.enum_certificates("ROOT"):
            if encoding == "x509_asn" and (trust is True or "1.3.6.1.5.5.7.3.1" in trust):
                pem.append(ssl.DER_cert_to_PEM_cert(der))
    if not pem:
        try:
            import certifi  # optional
            with open(certifi.where(), "r", encoding="utf-8") as f:
                pem.append(f.read())
        except (ImportError, OSError):
            pass
    return "\n".join(pem)


def write_bundle(path, ca_pem):
    """CA bundle for the child: the rehearse CA first, then the system roots."""
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(ca_pem.decode("ascii"))
        f.write("\n")
        f.write(system_roots_pem())
    return path
