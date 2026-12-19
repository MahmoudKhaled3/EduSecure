"""X.509 PKI for EduSecure: Root CA -> Issuer CA -> TLS leaf.

Design (docs/key_plan.md):

  * Root CA   self-signed ECDSA P-256, BasicConstraints ca=True (critical),
              KeyUsage keyCertSign + cRLSign (critical). The private key is
              written to ca_offline/ and moved offline after setup.
  * Issuer CA signed by the root, BasicConstraints ca=True path_length=0
              (critical), KeyUsage digitalSignature + keyCertSign + cRLSign
              (critical). Issues the TLS, document-signing and channel leaves;
              only the document-signing leaf signs receipts/certificates.
  * TLS leaf  ECDSA P-256, EKU serverAuth, KeyUsage digitalSignature,
              SAN DNS:localhost + IP:127.0.0.1.

All signatures use SHA-256. Status: implemented (Phase 1), including
verify_chain(), the chain check used by the public verify page (Phase 6).
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_ROOT_CN = "EduSecure Root CA"
_ISSUER_CN = "EduSecure Issuer CA"
_LEAF_CN = "localhost"

# Private OID reserved for EduSecure channel-leaf authentication (Phase 8).
# Under our own enterprise arc; documented in docs/algorithms.md.
CHANNEL_EKU_OID = x509.ObjectIdentifier("1.3.6.1.4.1.58537.1")


def _name(cn: str, org: str, ou: str, country: str = "EG") -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def generate_ecdsa_key() -> ec.EllipticCurvePrivateKey:
    """Fresh ECDSA P-256 key."""
    return ec.generate_private_key(ec.SECP256R1())


def _builder(subject: x509.Name, issuer: x509.Name, public_key, days: int) -> x509.CertificateBuilder:
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))  # clock-skew margin
        .not_valid_after(now + datetime.timedelta(days=days))
    )


def generate_root_ca(key, *, org: str, ou: str, cn: str = _ROOT_CN, days: int = 3650) -> x509.Certificate:
    """Self-signed Root CA certificate (10 years by default)."""
    name = _name(cn, org, ou)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    return (
        _builder(name, name, key.public_key(), days)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
        .sign(key, hashes.SHA256())
    )


def generate_issuer(key, root_cert: x509.Certificate, root_key, *, org: str, ou: str,
                    cn: str = _ISSUER_CN, days: int = 1825) -> x509.Certificate:
    """Issuer CA signed by the root; path_length=0 so it cannot sign further CAs."""
    name = _name(cn, org, ou)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    root_ski = root_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    return (
        _builder(name, root_cert.subject, key.public_key(), days)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(root_ski), critical=False)
        .sign(root_key, hashes.SHA256())
    )


def generate_tls_leaf(key, issuer_cert: x509.Certificate, issuer_key, *, org: str, ou: str,
                      cn: str = _LEAF_CN, days: int = 397,
                      dns_names=("localhost",), ips=("127.0.0.1",)) -> x509.Certificate:
    """End-entity server certificate: SAN localhost + 127.0.0.1, EKU serverAuth."""
    name = _name(cn, org, ou)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    issuer_ski = issuer_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    san = x509.SubjectAlternativeName(
        [x509.DNSName(n) for n in dns_names]
        + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    )
    return (
        _builder(name, issuer_cert.subject, key.public_key(), days)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(san, critical=False)
        .add_extension(ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski), critical=False)
        .sign(issuer_key, hashes.SHA256())
    )


def generate_signing_leaf(key, issuer_cert: x509.Certificate, issuer_key, *, org: str, ou: str,
                          cn: str = "EduSecure Signing Leaf", days: int = 1825) -> x509.Certificate:
    """Document-signing end-entity certificate for receipts and completion
    certificates: CA:FALSE, KeyUsage digitalSignature (critical). Deliberately
    NOT a TLS certificate — no EKU serverAuth and no SAN. Key separation: the
    Issuer CA signs this leaf; at runtime only THIS leaf's key is loaded."""
    return _document_leaf(key, issuer_cert, issuer_key, org=org, ou=ou, cn=cn, days=days)


def generate_channel_leaf(key, issuer_cert: x509.Certificate, issuer_key, *, org: str, ou: str,
                          cn: str = "EduSecure Channel Leaf", days: int = 1825) -> x509.Certificate:
    """End-entity certificate that authenticates the custom ECDHE channel
    handshake (Phase 8): CA:FALSE, KeyUsage digitalSignature, EKU =
    CHANNEL_EKU_OID (private OID) so it is cryptographically distinct from the
    signing leaf and the TLS leaf. Signed by the Issuer CA at provisioning."""
    return _document_leaf(key, issuer_cert, issuer_key, org=org, ou=ou, cn=cn, days=days,
                          eku=(CHANNEL_EKU_OID,))


def _document_leaf(key, issuer_cert: x509.Certificate, issuer_key, *, org: str, ou: str,
                   cn: str, days: int, eku: tuple = ()) -> x509.Certificate:
    """Shared builder for non-TLS end-entity leaves (signing, channel)."""
    name = _name(cn, org, ou)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    issuer_ski = issuer_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    builder = (
        _builder(name, issuer_cert.subject, key.public_key(), days)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski), critical=False)
    )
    if eku:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(list(eku)), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


def cert_fingerprint(cert: x509.Certificate) -> str:
    """Colon-separated uppercase SHA-256 fingerprint of the DER encoding.

    The Root CA fingerprint is published on the /security page and pinned by
    the public certificate-verify page (Phase 6).
    """
    der = cert.public_bytes(serialization.Encoding.DER)
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def cert_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def load_cert_pem(path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def _in_validity(cert: x509.Certificate, now: datetime.datetime) -> bool:
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def verify_chain(chain, root: x509.Certificate) -> None:
    """Verify that `chain` = [leaf, intermediate, ...] terminates at `root`.

    Checks, in order:
      * every link: exact issuer->subject binding, signature over the child
        (verify_directly_issued_by), and the validity window;
      * every issuing cert (root included) has BasicConstraints ca=True AND
        KeyUsage keyCertSign;
      * the end-entity certificate (chain[0]) has KeyUsage digitalSignature —
        it may sign documents, nothing more;
      * BasicConstraints path_length is honoured (an issuer may not have more
        CA certificates below it than its path_length allows).

    Raises ValueError with a generic message on ANY failure (no details leaked).
    """
    if not chain:
        raise ValueError("certificate chain verification failed")
    full = list(chain) + [root]
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_flags = []
    for cert in full:
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            ca_flags.append(bc.ca)
        except x509.ExtensionNotFound:
            ca_flags.append(False)

    if ca_flags[0]:
        raise ValueError("certificate chain verification failed")

    for child, issuer in zip(full, full[1:]):
        try:
            child.verify_directly_issued_by(issuer)
        except Exception as exc:
            raise ValueError("certificate chain verification failed") from exc
        if not _in_validity(child, now):
            raise ValueError("certificate chain verification failed")

    for cert in full:
        if not _in_validity(cert, now):
            raise ValueError("certificate chain verification failed")

    # Every issuer position (all except the leaf) must be a CA with keyCertSign;
    # honour path_length. The leaf must be authorized for digital signatures.
    for j in range(1, len(full)):
        if not ca_flags[j]:
            raise ValueError("certificate chain verification failed")
        bc = full[j].extensions.get_extension_for_class(x509.BasicConstraints).value
        ca_below = sum(1 for k in range(j) if ca_flags[k])
        if bc.path_length is not None and ca_below > bc.path_length:
            raise ValueError("certificate chain verification failed")
        try:
            issuer_ku = full[j].extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            raise ValueError("certificate chain verification failed")
        if not issuer_ku.key_cert_sign:
            raise ValueError("certificate chain verification failed")
    try:
        leaf_ku = full[0].extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise ValueError("certificate chain verification failed")
    if not leaf_ku.digital_signature:
        raise ValueError("certificate chain verification failed")
