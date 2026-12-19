"""Phase 1 tests: known-answer vectors, canonical JSON, HKDF subkeys, PKI chain.

Vector provenance is stated per test:
  * "published"  = the expected value is an independently published vector
    (RFC / standard) that we typed in from the source, NOT computed by this code;
  * "pinned"     = the expected value was computed with this stack once and is
    pinned here as a regression vector (cannot by itself detect a library bug).
"""
import hashlib
import hmac as hmac_mod

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto import canonical, certs, keys

# --------------------------------------------------------------------------
# Known-answer vectors
# --------------------------------------------------------------------------


def test_sha256_empty_published():
    assert hashlib.sha256(b"").hexdigest() == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


def test_sha256_abc_published():
    assert hashlib.sha256(b"abc").hexdigest() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


def test_hmac_sha256_rfc4231_tc2_published():
    # RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
    mac = hmac_mod.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256)
    assert mac.hexdigest() == (
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")


def test_hkdf_sha256_rfc5869_tc1_published():
    # RFC 5869 test case 1 (SHA-256): IKM 0x0b*22, salt 000102..0c, info f0..f9, L=42
    okm = HKDF(
        algorithm=hashes.SHA256(), length=42,
        salt=bytes.fromhex("000102030405060708090a0b0c"),
        info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
    ).derive(bytes.fromhex("0b" * 22))
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865")


def test_pbkdf2_sha256_vector_published():
    # Commonly published PBKDF2-HMAC-SHA256 vector: password/salt, c=1, dkLen=32
    assert hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1, 32).hex() == (
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")


def test_pbkdf2_600k_pinned():
    # Documents the exact parameters crypto/passwords.py will use (Phase 3).
    assert hashlib.pbkdf2_hmac(
        "sha256", b"correct horse battery staple", b"edusecure-test-salt", 600_000, 32
    ).hex() == "77259346653f00a3452ef140e76cdae331f6c54bdb2c1b2b86708941361fb10e"


def test_aes256gcm_zero_vector_pinned():
    # AES-256-GCM, all-zero key/IV, 16-byte zero plaintext -> ct||tag (pinned).
    out = AESGCM(bytes(32)).encrypt(bytes(12), bytes(16), None)
    assert out.hex() == (
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")


# --------------------------------------------------------------------------
# GCM properties we will rely on in Phase 4 (AAD binding, tamper detection)
# --------------------------------------------------------------------------


def test_aesgcm_tamper_fails():
    key = AESGCM.generate_key(bit_length=256)
    nonce = b"\xa1" * 12
    ct = AESGCM(key).encrypt(nonce, b"grade data", b"aad")
    bad = bytearray(ct)
    bad[0] ^= 0x01  # flip one bit
    with pytest.raises(Exception):
        AESGCM(key).decrypt(nonce, bytes(bad), b"aad")


def test_aesgcm_aad_swap_fails():
    key = AESGCM.generate_key(bit_length=256)
    nonce = b"\xa2" * 12
    ct = AESGCM(key).encrypt(nonce, b"secret", b"grade|student=1|course=2")
    # Same key+nonce, wrong record context -> must fail despite valid tag bytes.
    with pytest.raises(Exception):
        AESGCM(key).decrypt(nonce, ct, b"grade|student=2|course=2")


# --------------------------------------------------------------------------
# crypto.keys — HKDF subkey separation
# --------------------------------------------------------------------------


def test_derive_key_deterministic():
    root = keys.generate_root_secret()
    assert keys.derive_key(root, keys.LABEL_COOKIE_HMAC) == keys.derive_key(
        root, keys.LABEL_COOKIE_HMAC)


def test_distinct_labels_give_distinct_keys():
    root = keys.generate_root_secret()
    cookie = keys.derive_key(root, keys.LABEL_COOKIE_HMAC)
    webhook = keys.derive_key(root, keys.LABEL_WEBHOOK_HMAC)
    assert cookie != webhook
    assert len(cookie) == len(webhook) == 32


def test_different_root_gives_different_key():
    k1 = keys.derive_key(keys.generate_root_secret(), keys.LABEL_COOKIE_HMAC)
    k2 = keys.derive_key(keys.generate_root_secret(), keys.LABEL_COOKIE_HMAC)
    assert k1 != k2


def test_empty_label_rejected():
    with pytest.raises(ValueError):
        keys.derive_key(b"\x01" * 32, "")


# --------------------------------------------------------------------------
# crypto.canonical — canonical JSON
# --------------------------------------------------------------------------


def test_canonical_json_order_independent():
    a = canonical.canonical_json({"b": 1, "a": {"y": 2, "x": 3}})
    b = canonical.canonical_json({"a": {"x": 3, "y": 2}, "b": 1})
    assert a == b == b'{"a":{"x":3,"y":2},"b":1}'


def test_canonical_json_rejects_floats():
    with pytest.raises(ValueError):
        canonical.canonical_json({"amount": 250.50})
    with pytest.raises(ValueError):  # nested too
        canonical.canonical_json({"ok": [1, {"bad": 0.5}]})


def test_canonical_json_no_whitespace_exact_bytes():
    out = canonical.canonical_json({"student": "Mona Álvarez", "grade": 95})
    assert out == '{"grade":95,"student":"Mona Álvarez"}'.encode("utf-8")


def test_canonical_json_accepts_int_money():
    # 250.00 EGP as integer piasters (hard rule 6).
    assert canonical.canonical_json({"price_piasters": 25000}) == b'{"price_piasters":25000}'


# --------------------------------------------------------------------------
# PKI — generation constraints + chain verification
# --------------------------------------------------------------------------


@pytest.fixture(scope="module")
def pki():
    root_key = certs.generate_ecdsa_key()
    root = certs.generate_root_ca(root_key, org="EduSecure", ou="Test")
    issuer_key = certs.generate_ecdsa_key()
    issuer = certs.generate_issuer(issuer_key, root, root_key, org="EduSecure", ou="Test")
    leaf_key = certs.generate_ecdsa_key()
    leaf = certs.generate_tls_leaf(leaf_key, issuer, issuer_key, org="EduSecure", ou="Test")
    return {"root": root, "issuer": issuer, "leaf": leaf,
            "root_key": root_key, "issuer_key": issuer_key}


def test_chain_verifies(pki):
    certs.verify_chain([pki["leaf"], pki["issuer"]], pki["root"])  # must not raise


def test_chain_rejects_wrong_root(pki):
    other_key = certs.generate_ecdsa_key()
    other_root = certs.generate_root_ca(other_key, org="EduSecure", ou="Test")
    with pytest.raises(ValueError):
        certs.verify_chain([pki["leaf"], pki["issuer"]], other_root)


def test_chain_rejects_self_signed_leaf(pki):
    with pytest.raises(ValueError):
        certs.verify_chain([pki["leaf"]], pki["leaf"])


def test_chain_rejects_missing_intermediate(pki):
    # leaf -> root directly: signature is by the issuer key, must fail.
    with pytest.raises(ValueError):
        certs.verify_chain([pki["leaf"]], pki["root"])


def test_root_constraints(pki):
    root = pki["root"]
    assert root.issuer == root.subject  # self-signed
    bc_ext = root.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc_ext.critical and bc_ext.value.ca and bc_ext.value.path_length is None
    ku_ext = root.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku_ext.critical
    assert ku_ext.value.key_cert_sign and ku_ext.value.crl_sign
    assert not ku_ext.value.digital_signature


def test_issuer_path_length_zero(pki):
    issuer = pki["issuer"]
    bc_ext = issuer.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc_ext.critical and bc_ext.value.ca and bc_ext.value.path_length == 0
    ku_ext = issuer.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku_ext.critical
    assert ku_ext.value.digital_signature and ku_ext.value.key_cert_sign


def test_leaf_constraints(pki):
    leaf = pki["leaf"]
    bc_ext = leaf.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc_ext.critical and not bc_ext.value.ca
    ku_ext = leaf.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku_ext.critical and ku_ext.value.digital_signature
    assert not ku_ext.value.key_cert_sign and not ku_ext.value.crl_sign
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    from cryptography.x509.oid import ExtendedKeyUsageOID
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["localhost"]
    import ipaddress
    assert san.get_values_for_type(x509.IPAddress) == [ipaddress.ip_address("127.0.0.1")]


def test_fingerprint_stable_across_pem_roundtrip(pki):
    from cryptography.hazmat.primitives import serialization
    pem = certs.cert_to_pem(pki["root"])
    reloaded = x509.load_pem_x509_certificate(pem)
    assert certs.cert_fingerprint(reloaded) == certs.cert_fingerprint(pki["root"])
    assert len(certs.cert_fingerprint(reloaded)) == 95  # 64 hex + 31 colons
