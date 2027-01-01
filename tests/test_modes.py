import pytest

from pygmssl import SM4, SM4GCM, SM4CCM, _native
from pygmssl.sm4 import MOD
from pygmssl.exceptions import InvalidTag, GmSSLException

KEY = bytes(range(16))


# RFC 8998 Appendix A, as used by GmSSL v3.2.0's SM4 tests.
@pytest.mark.parametrize("algorithm,expected", [
    (SM4GCM, "17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735"
             "d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d"
             "83de3541e4c2b58177e065a9bf7b62ec"),
    (SM4CCM, "48af93501fa62adbcd414cce6034d895dda1bf8f132f042098661572e7483094"
             "fd12e518ce062c98acee28d95df4416bed31a2f04476c18bb40c84a74b97dc5b"
             "16842d4fa186f56ab33256971fa110f4"),
])
def test_rfc8998(algorithm, expected):
    cipher = algorithm(bytes.fromhex("0123456789abcdeffedcba9876543210"))
    nonce = bytes.fromhex("00001234567800000000abcd")
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    data = b"".join(bytes([value]) * 8 for value in bytes.fromhex("aabbccddeeffeeaa"))
    sealed = cipher.encrypt(nonce, data, aad)
    assert sealed.hex() == expected
    assert cipher.decrypt(nonce, sealed, aad) == data
    for invalid in (sealed[:-1], sealed[:8], bytes(16), bytes([sealed[0] ^ 1]) + sealed[1:]):
        with pytest.raises(InvalidTag):
            cipher.decrypt(nonce, invalid, aad)
    with pytest.raises(InvalidTag):
        cipher.decrypt(nonce, sealed, aad + b"!")
    with pytest.raises(InvalidTag):
        cipher.decrypt(bytes(12), sealed, aad)


@pytest.mark.parametrize("algorithm,ivlen", [(SM4GCM, 12), (SM4CCM, 7), (SM4CCM, 13)])
@pytest.mark.parametrize("data", [b"", b"a", bytes(15), bytes(16), bytes(33)])
def test_aead_lengths(algorithm, ivlen, data):
    cipher = algorithm(KEY)
    nonce = bytes(ivlen)
    assert cipher.decrypt(nonce, cipher.encrypt(nonce, data)) == data


def test_reject_invalid_aead():
    with pytest.raises(ValueError):
        SM4GCM(b"short")
    for alg, size in [(SM4GCM, 11), (SM4CCM, 6), (SM4CCM, 14)]:
        with pytest.raises(ValueError):
            alg(KEY).encrypt(bytes(size), b"abc")
    with pytest.raises(ValueError):
        SM4CCM(KEY).encrypt(bytes(13), bytes(65536))
    with pytest.raises(TypeError):
        SM4GCM(KEY).encrypt("not bytes", b"abc")
    with pytest.raises(ValueError):
        _native.aead(KEY, bytes(12), b"", b"short", False, True)


# OpenSSL enc -sm4-{ctr,cfb,ofb}, 17 bytes cross a full block.
@pytest.mark.parametrize("mode,last", [(MOD.CTR, "bd"), (MOD.CFB, "39"), (MOD.OFB, "93")])
def test_openssl_modes(mode, last):
    data = b"abcd1234567890123"
    cipher = SM4(KEY, mode=mode, iv=KEY)
    encrypted = cipher.encrypt(data)
    assert encrypted.hex() == "ee1a155ad15220d482541b7ab6e063bf" + last
    assert cipher.decrypt(encrypted) == data
    assert cipher.iv == bytes(range(16))
    assert cipher.encrypt(b"") == b""


def test_xts():
    # GmSSL v3.2.0 tests/sm4_xtstest.c: partial final block.
    key = bytes.fromhex("68d90424687cc2043595091a78a44ec2c639c3ecc6b14d7ac42ce74e582fa3dc")
    tweak = bytes.fromhex("601cd97ddeb1c75bbe5865072f3dc7a8")
    cipher = SM4(key, mode=MOD.XTS, iv=tweak)
    msg = bytes.fromhex("686579667269656e64736c657473676574656e6372797074656421")
    assert cipher.encrypt(msg).hex() == "34143fbf6cb3a97feb84f866d85e01f8d15ed03905552cb12cd567"
    for data in (msg, bytes(16), bytes(64), bytes(99)):
        assert cipher.decrypt(cipher.encrypt(data)) == data
    for k, data in [(key, b"short"), (KEY * 2, msg), (KEY, msg)]:
        with pytest.raises(ValueError):
            SM4(k, mode=MOD.XTS, iv=tweak).encrypt(data)


@pytest.mark.parametrize("n", [0, 1, 15, 16, 17, 31, 32, 33, 1025])
def test_ctr_stream(n):
    cipher = SM4(KEY, mode=MOD.CTR, iv=bytes(16))
    plain = bytes(range(251)) * (n // 251) + bytes(range(n % 251))
    enc = cipher.encryptor()
    chunks = [enc.update(b"")] + [enc.update(plain[i:i + 7]) for i in range(0, n, 7)]
    encrypted = b"".join(chunks) + enc.finalize()
    assert encrypted == cipher.encrypt(plain)
    dec = cipher.decryptor()
    assert dec.update(encrypted[:11]) + dec.update(encrypted[11:]) + dec.finalize() == plain
    with pytest.raises(ValueError):
        enc.update(b"late")
    with pytest.raises(ValueError):
        dec.finalize()


def test_invalid_ctr():
    for key, iv in [(b"", KEY), (KEY, b"")]:
        cipher = SM4(key, mode=MOD.CTR, iv=iv)
        with pytest.raises(ValueError):
            cipher.encryptor()
        with pytest.raises(ValueError):
            cipher.encrypt(b"bad")
    with pytest.raises(ValueError):
        SM4(KEY, mode=MOD.CBC, iv=KEY).encryptor()
    with pytest.raises(TypeError):
        SM4(KEY, mode=MOD.CTR, iv=KEY).encrypt("message")
    with pytest.raises(TypeError):
        SM4("not binary", mode=MOD.CTR, iv=KEY).encryptor()
    with pytest.raises(TypeError):
        SM4(KEY, mode=MOD.CTR, iv=KEY).encryptor().update("message")
    with pytest.raises(GmSSLException):
        SM4(KEY, mode=MOD.CBC, iv=KEY).decrypt(bytes(16))
