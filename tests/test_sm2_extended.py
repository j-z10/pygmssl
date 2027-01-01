import base64
from datetime import timezone
from pathlib import Path

import pytest

from pygmssl import SM2
from pygmssl.x509 import Certificate

FIXTURES = Path(__file__).parent / "fixtures"


def test_certificate():
    pem = (FIXTURES / "sm2.pem").read_bytes()
    cert = Certificate.from_pem(pem)
    expected = bytes.fromhex(
        "1ff8987035a7085ce0e3e6ad4ffab444addf645ebb9e708dde063d1b55a57fe1"
        "a9ffcd516bc537fcc4deb2aa27d0445484f5b627a7db04d28d31340f15a82874")
    assert cert.version == 3 and cert.serial_number == 42
    assert cert.not_before.tzinfo == timezone.utc and cert.not_before < cert.not_after
    assert cert.subject == cert.issuer and b"pygmssl.test" in cert.subject
    assert cert.public_key.pub_key == expected
    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
    assert Certificate.from_der(der).public_key.pub_key == expected
    with pytest.raises(ValueError):
        cert.public_key.sign(b"test")
    for data in (b"", pem + pem, (FIXTURES / "p256.pem").read_bytes()):
        with pytest.raises(ValueError):
            Certificate.from_pem(data)
    with pytest.raises(ValueError):
        Certificate.from_der(der + b"!")
    with pytest.raises(TypeError):
        Certificate.from_der("bad")


@pytest.mark.parametrize("password", [None, b"test-password"])
def test_private_der(password):
    key = SM2.generate_new_pair()
    der = key.export_private_key_to_der(password=password)
    restored = SM2.import_private_key_from_der(der, password=password)
    assert restored.pri_key == key.pri_key
    assert restored.pub_key == key.pub_key
    for invalid in (der[:-1], der + b"!"):
        with pytest.raises(ValueError):
            SM2.import_private_key_from_der(invalid, password=password)
    public = SM2.import_public_key_from_der(key.export_public_key_to_der())
    assert public.pub_key == key.pub_key
    with pytest.raises(ValueError):
        public.export_private_key_to_der(password=password)
    with pytest.raises(ValueError):
        SM2.import_public_key_from_der(der)


def test_private_der_password():
    key = SM2.generate_new_pair()
    with pytest.raises(ValueError):
        key.export_private_key_to_der(password=b"")
    encrypted = key.export_private_key_to_der(password=b"pw")
    with pytest.raises(ValueError):
        SM2.import_private_key_from_der(encrypted, password=b"different")
    with pytest.raises(TypeError):
        SM2.import_private_key_from_der(encrypted, password="pw")


def test_ecdh():
    a, b = SM2.generate_new_pair(), SM2.generate_new_pair()
    pub_a, pub_b = SM2(pub_key=a.pub_key), SM2(pub_key=b.pub_key)
    secret = a.ecdh(pub_b)
    assert len(secret) == 32 and secret == b.ecdh(pub_a)
    with pytest.raises(ValueError):
        pub_a.ecdh(pub_b)
    with pytest.raises(ValueError):
        a.ecdh(SM2())


@pytest.mark.parametrize("raw", [False, True])
@pytest.mark.parametrize("data", [b"", b"a\x00b", bytes(65537)])
def test_sm2_stream(raw, data):
    key = SM2.generate_new_pair()
    public = SM2(pub_key=key.pub_key)
    signer = key.signer(id=b"test", asn1=raw)
    signer.update(data[:17])
    signer.update(data[17:])
    sig = signer.finalize()
    assert public.verify(data, sig, id=b"test", asn1=raw)
    with pytest.raises(ValueError):
        signer.finalize()
    with pytest.raises(ValueError):
        signer.update(b"more")
    verifier = public.verifier(id=b"test", asn1=raw)
    verifier.update(data[:5])
    verifier.update(data[5:])
    assert verifier.finalize(key.sign(data, id=b"test", asn1=raw))
    with pytest.raises(ValueError):
        verifier.finalize(sig)
    mismatch = public.verifier(asn1=raw)
    mismatch.update(data)
    assert not mismatch.finalize(sig)


def test_stream_state():
    pair = SM2.generate_new_pair()
    with pytest.raises(ValueError):
        SM2(pub_key=pair.pub_key).signer()
    for identity in (b"", bytes(8192)):
        with pytest.raises(ValueError):
            pair.verifier(id=identity)
    with pytest.raises(TypeError):
        pair.signer(id="not bytes")
    with pytest.raises(TypeError):
        pair.signer().update("not bytes")
    with pytest.raises(TypeError):
        pair.verifier().finalize("not bytes")
    assert pair.verify(b"", pair.signer().finalize())
