import base64
import subprocess
import sys

import pytest

from pygmssl import SM2, SM3, SM4
from pygmssl.sm3 import SM3HMAC
from pygmssl.sm4 import MOD


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 4095, 4096, 4097])
def test_binary_inputs(size):
    data = (b"\x00abc" * (size // 4 + 1))[:size]
    cipher = SM4(bytes(16), mode=MOD.CBC, iv=bytes(16))
    ciphertext = cipher.encrypt(data)
    assert len(ciphertext) == (size // 16 + 1) * 16
    assert cipher.decrypt(ciphertext) == data
    for new in (SM3, lambda: SM3HMAC(key=b"test")):
        whole, split = new(), new()
        whole.update(data)
        split.update(data[:17])
        split.update(data[17:])
        assert whole.digest() == split.digest()
    key = SM2.generate_new_pair()
    signature = key.sign(data)
    assert key.verify(data, signature)
    assert not key.verify(data + b"x", signature)


def test_invalid_lengths():
    with pytest.raises(ValueError):
        SM4(b"short", mode=MOD.CBC, iv=bytes(16)).encrypt(b"")
    with pytest.raises(ValueError):
        SM4(bytes(16), mode=MOD.CBC, iv=b"short").encrypt(b"")
    cipher = SM4(bytes(16), mode=MOD.CBC, iv=bytes(16))
    for invalid in (b"", bytes(15), bytes(17)):
        with pytest.raises(ValueError):
            cipher.decrypt(invalid)
    key = SM2.generate_new_pair()
    with pytest.raises(ValueError):
        key.encrypt(b"")
    data = bytes(range(255))
    assert key.decrypt(key.encrypt(data)) == data


def test_public_pem_validation():
    key = SM2.generate_new_pair()
    pem = key.export_public_key_to_pem()
    lines = pem.splitlines()
    assert SM2.import_public_key_from_pem(b"\r\n".join(lines)).pub_key == key.pub_key
    der = base64.b64decode(b"".join(lines[1:-1]))
    extra = b"\n".join([lines[0], base64.b64encode(der + b"x"), lines[-1]])
    for invalid in (b"", pem.replace(b"PUBLIC KEY", b"PRIVATE KEY"), extra):
        with pytest.raises(ValueError):
            SM2.import_public_key_from_pem(invalid)


def test_optimized_pem_round_trip():
    subprocess.run([sys.executable, "-O", "-c", """
from pygmssl import SM2
key = SM2.generate_new_pair()
pub = SM2.import_public_key_from_pem(key.export_public_key_to_pem())
pem = key.export_private_key_to_encrypted_pem(b"test")
private = SM2.import_private_key_from_encrypted_pem(pem, b"test")
if pub.pub_key != key.pub_key or private.pri_key != key.pri_key:
    raise RuntimeError("PEM round trip failed")
"""], check=True, timeout=30)
