"""Isolate certificate date/path/CA denials from unrelated invalid usages."""
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from crypto import certs


@pytest.fixture
def pki():
    root_key, issuer_key, leaf_key = [certs.generate_ecdsa_key() for _ in range(3)]
    root = certs.generate_root_ca(root_key, org="EduSecure", ou="Review")
    issuer = certs.generate_issuer(issuer_key, root, root_key, org="EduSecure", ou="Review")
    leaf = certs.generate_channel_leaf(leaf_key, issuer, issuer_key, org="EduSecure", ou="Review")
    certs.verify_chain([leaf, issuer], root)
    return root_key, issuer_key, leaf_key, root, issuer, leaf


def rebuild(cert, signer, *, dates=None, replacement=None):
    before, after = dates or (cert.not_valid_before_utc, cert.not_valid_after_utc)
    builder = (x509.CertificateBuilder().subject_name(cert.subject).issuer_name(cert.issuer)
               .public_key(cert.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(before).not_valid_after(after))
    for ext in cert.extensions:
        value = replacement if replacement is not None and isinstance(ext.value, type(replacement)) else ext.value
        builder = builder.add_extension(value, ext.critical)
    return builder.sign(signer, hashes.SHA256())


@pytest.mark.parametrize("position", ["root", "issuer", "leaf"])
@pytest.mark.parametrize("period", ["expired", "future"])
def test_chain_rejects_invalid_validity_with_other_checks_valid(pki, position, period):
    root_key, issuer_key, _, root, issuer, leaf = pki
    now = datetime.datetime.now(datetime.timezone.utc)
    offsets = (-2, -1) if period == "expired" else (1, 2)
    dates = tuple(now + datetime.timedelta(days=n) for n in offsets)
    if position == "root":
        root = rebuild(root, root_key, dates=dates)
    elif position == "issuer":
        issuer = rebuild(issuer, root_key, dates=dates)
    else:
        leaf = rebuild(leaf, issuer_key, dates=dates)
    with pytest.raises(ValueError, match="^certificate chain verification failed$"):
        certs.verify_chain([leaf, issuer], root)


def test_chain_rejects_ca_leaf_with_valid_signature_and_key_usage(pki):
    _, issuer_key, _, root, issuer, leaf = pki
    leaf = rebuild(leaf, issuer_key, replacement=x509.BasicConstraints(ca=True, path_length=0))
    with pytest.raises(ValueError, match="^certificate chain verification failed$"):
        certs.verify_chain([leaf, issuer], root)


def test_chain_rejects_subordinate_ca_below_path_length_zero(pki):
    _, issuer_key, _, root, issuer, _ = pki
    subkey, leafkey = certs.generate_ecdsa_key(), certs.generate_ecdsa_key()
    sub = certs.generate_issuer(subkey, issuer, issuer_key, org="EduSecure", ou="Review", cn="Sub-issuer")
    leaf = certs.generate_channel_leaf(leafkey, sub, subkey, org="EduSecure", ou="Review")
    with pytest.raises(ValueError, match="^certificate chain verification failed$"):
        certs.verify_chain([leaf, sub, issuer], root)


def test_chain_rejects_issuer_without_key_cert_sign(pki):
    root_key, _, _, root, issuer, leaf = pki
    ku = x509.KeyUsage(digital_signature=True, content_commitment=False,
                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                       key_cert_sign=False, crl_sign=True, encipher_only=False, decipher_only=False)
    issuer = rebuild(issuer, root_key, replacement=ku)
    with pytest.raises(ValueError, match="^certificate chain verification failed$"):
        certs.verify_chain([leaf, issuer], root)
