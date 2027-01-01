"""Public API contracts for invalid inputs and native errors."""
import pytest

from pygmssl import SM2, SM4, _native
from pygmssl.exceptions import GmSSLException
from pygmssl.sm4 import MOD


def test_matching_public_key_preserves_private_key():
    key = SM2.generate_new_pair()
    public = key.pub_key
    key.set_pub(public)
    assert SM2(pub_key=public).verify(b"message", key.sign(b"message"))


def test_raw_signature_requires_explicit_format():
    key = SM2.generate_new_pair()
    raw = key.sign(b"data", asn1=True)
    with pytest.raises(ValueError, match="asn1"):
        key.verify(b"data", raw)


@pytest.mark.parametrize("identity", [b"", b"x" * 8192])
def test_invalid_za_identity(identity):
    with pytest.raises(ValueError):
        SM2.generate_new_pair().compute_z(identity)


def test_reject_nul_password_on_import():
    pem = SM2.generate_new_pair().export_private_key_to_encrypted_pem(b"demo")
    with pytest.raises(ValueError, match="NUL"):
        SM2.import_private_key_from_encrypted_pem(pem, b"demo\x00suffix")


def test_public_key_cannot_export_private_key():
    peer = SM2(pub_key=SM2.generate_new_pair().pub_key)
    with pytest.raises(ValueError):
        peer.export_private_key_to_encrypted_pem(b"demo")


def test_invalid_sm2_ciphertext():
    with pytest.raises(GmSSLException) as err:
        SM2.generate_new_pair().decrypt(bytes(64))
    assert isinstance(err.value.__cause__, RuntimeError)


@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_signature_backend_error(monkeypatch, operation):
    key = SM2.generate_new_pair()
    signature = key.sign(b"data")

    def fail(*args):
        raise RuntimeError("signature backend unavailable")

    monkeypatch.setattr(_native, "signature", fail)
    with pytest.raises(GmSSLException, match="backend unavailable") as err:
        if operation == "sign":
            key.sign(b"data")
        else:
            key.verify(b"data", signature)
    assert isinstance(err.value.__cause__, RuntimeError)


def test_unsupported_mode():
    with pytest.raises(ValueError, match="mode"):
        SM4(bytes(16), mode="unknown", iv=bytes(16))


def test_invalid_cbc_padding():
    cipher = SM4(bytes(16), mode=MOD.CBC, iv=bytes(16))
    with pytest.raises(GmSSLException) as err:
        cipher.decrypt(bytes(16))
    assert isinstance(err.value.__cause__, RuntimeError)


@pytest.mark.parametrize("operation", [
    lambda key: key.sign("message"),
    lambda key: key.verify(b"message", "not a signature"),
    lambda key: key.compute_z("identity"),
    lambda key: key.encrypt("message"),
    lambda key: key.export_private_key_to_encrypted_pem("password"),
    lambda key: key.set_pub("a" * 64),
    lambda key: SM4(bytes(16), mode=MOD.CBC, iv=bytes(16)).encrypt("message"),
])
def test_text_requires_explicit_encoding(operation):
    with pytest.raises(TypeError):
        operation(SM2.generate_new_pair())


def test_digest_rejects_text():
    from pygmssl import SM3
    from pygmssl.sm3 import SM3HMAC

    with pytest.raises(TypeError):
        SM3().update("message")
    with pytest.raises(TypeError):
        SM3HMAC("key")
