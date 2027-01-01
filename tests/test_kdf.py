import pytest

from pygmssl.sm3 import hkdf, kdf, pbkdf2


def test_openssl_sm3_vectors():
    # OpenSSL 3.6.1 kdf -keylen 48 -kdfopt digest:SM3 with X963KDF, HKDF, PBKDF2.
    assert kdf(b"abc", 48).hex() == (
        "fe1ea80dac6f100c33537bd24619ec7c72a1e8b1ffeaefb1eb52a37791fdaf61"
        "9db16c0ac7bebb47238c6cc925ff66af")
    assert hkdf(b"abc", 48, salt=b"salt", info=b"context").hex() == (
        "841240a4e13c5b50e7f60fcf163cc74be674fab2abdf06d73459cb98b7f78cfa"
        "da22e4f0dacc52994eeecb301ab20991")
    assert pbkdf2(b"password", b"salt", 10000, 48).hex() == (
        "738c8c432372d98a73350bc252209e4cf2acdde7cc816730b9812bdfd55c1265"
        "22b2c8a59d8293314c29c1d7be95ca4a")


def test_kdf_boundaries():
    assert len(hkdf(b"key", 8160)) == 8160
    assert kdf(b"abc", 1) == kdf(b"abc", 32)[:1]
    assert pbkdf2(b"a\0b", b"salt", 10000) != pbkdf2(b"a", b"salt", 10000)
    for size in (-1, 0, 2**24 + 1):
        with pytest.raises(ValueError):
            kdf(b"abc", size)
    with pytest.raises(ValueError):
        hkdf(b"abc", 8161)
    with pytest.raises(TypeError):
        kdf("text", 1)
    for salt, count in [(b"", 10000), (bytes(65), 10000), (b"s", 9999), (b"s", 2**24)]:
        with pytest.raises(ValueError):
            pbkdf2(b"password", salt, count)
