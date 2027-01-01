from itertools import product

import pytest

from pygmssl import SM2, CiphertextFormat, convert_ciphertext, decrypt_file, encrypt_file, seal, unseal
from pygmssl import _native, envelope
from pygmssl.exceptions import InvalidTag, GmSSLException


@pytest.fixture
def key():
    return SM2.generate_new_pair()


@pytest.mark.parametrize("length", [1, 32, 127, 128, 255])
def test_all_formats(key, length):
    message = bytes(range(length))
    der = key.encrypt(message)
    raw = convert_ciphertext(der, "DER", "C1C3C2")
    assert len(raw) == length + 97 and raw[0] == 4
    assert convert_ciphertext(der, "DER", "C1C2C3") == raw[:65] + raw[97:] + raw[65:97]
    for source, target in product(CiphertextFormat, repeat=2):
        data = convert_ciphertext(der, "DER", source)
        converted = convert_ciphertext(data, source, target)
        assert key.decrypt(converted, format=target) == message
        assert convert_ciphertext(converted, target, "DER") == der


def test_invalid_formats(key):
    der = key.encrypt(b"message")
    raw = key.encrypt(b"message", format="C1C3C2")
    for invalid in (der[:-1], der + b"!", bytes(367), b"bad"):
        with pytest.raises(ValueError):
            convert_ciphertext(invalid, "DER", "C1C3C2")
    for invalid in (b"", bytes(353), b"\x04" + bytes(97), b"\x03" + raw[1:]):
        with pytest.raises(ValueError):
            convert_ciphertext(invalid, "C1C3C2", "DER")
    for invalid in (b"", bytes(353)):
        with pytest.raises(ValueError):
            _native.ciphertext_der(invalid, True)
    with pytest.raises(TypeError):
        _native.ciphertext_der(None, True)
    with pytest.raises(TypeError):
        convert_ciphertext("text", "C1C2C3", "DER")
    with pytest.raises(ValueError):
        key.encrypt(b"msg", format="auto")
    with pytest.raises(GmSSLException):
        key.decrypt(raw, format="C1C2C3")


@pytest.mark.parametrize("data", [b"", b"a", bytes(1048577)])
def test_envelope(key, data):
    pub = SM2(pub_key=key.pub_key)
    encrypted = seal(pub, data, aad=b"metadata")
    assert encrypted != seal(pub, data, aad=b"metadata")
    assert unseal(key, encrypted, aad=b"metadata") == data
    with pytest.raises(InvalidTag):
        unseal(key, encrypted)
    for other in (pub, SM2.generate_new_pair()):
        with pytest.raises(InvalidTag):
            unseal(other, encrypted, aad=b"metadata")
    with pytest.raises(TypeError):
        seal(pub, data, aad="text")


@pytest.mark.parametrize("size", [0, 1, 16, 17, 33, 1024])
def test_file(key, tmp_path, size):
    source, encrypted, output = [tmp_path / name for name in ("原文", "密文", "output")]
    data = bytes(i % 251 for i in range(size))
    source.write_bytes(data)
    encrypt_file(SM2(pub_key=key.pub_key), source, encrypted, chunk_size=16, aad=b"id")
    assert unseal(key, encrypted.read_bytes(), aad=b"id") == data
    decrypt_file(key, encrypted, output, aad=b"id")
    assert output.read_bytes() == data
    with pytest.raises(FileExistsError):
        decrypt_file(key, encrypted, source, aad=b"id")
    assert source.read_bytes() == data
    encrypted.write_bytes(seal(key, data))
    output.unlink()
    decrypt_file(key, encrypted, output)
    assert output.read_bytes() == data


def test_bad_records_leave_no_output(key, tmp_path):
    plain, encrypted, output = [tmp_path / name for name in ("a", "b", "c")]
    plain.write_bytes(b"12345678")
    for size in (0, 2**24 + 1, 0.5):
        with pytest.raises(ValueError):
            encrypt_file(key, plain, encrypted, chunk_size=size)
    encrypt_file(key, plain, encrypted, chunk_size=4)
    data = encrypted.read_bytes()
    h, first, second, end = data[:121], data[121:145], data[145:169], data[169:]
    assert len(end) == 20
    for bad in (b"", b"!" + data[1:], h[:8] + bytes(113) + data[121:], h + b"\xff"*4,
                h + second + first + end, h + first + first + end, h + first + end,
                data[:-20], data[:-1], data + b"!", data[:-1] + bytes([data[-1] ^ 1])):
        encrypted.write_bytes(bad)
        with pytest.raises(InvalidTag):
            decrypt_file(key, encrypted, output)
        assert set(tmp_path.iterdir()) == {plain, encrypted}


def test_record_limit(key, monkeypatch):
    encrypted = seal(key, b"x")
    monkeypatch.setattr(envelope, "_RECORDS", 1)
    with pytest.raises(ValueError):
        seal(key, b"x")
    with pytest.raises(InvalidTag):
        unseal(key, encrypted)


def test_v1_wire_format(key, tmp_path):
    from pygmssl import SM3, SM4GCM

    source, target = tmp_path / "plain", tmp_path / "encrypted"
    source.write_bytes(b"abcde")
    encrypt_file(key, source, target, aad=b"meta", chunk_size=3)
    data = target.read_bytes()
    assert data[:8] == b"PYGMSSL\x01"
    session = key.decrypt(data[8:121], format="C1C3C2")
    context = SM3(data[:121] + b"meta").digest()
    offset = 121
    for index, expected in enumerate((b"abc", b"de", b"")):
        length = len(expected).to_bytes(4, "big")
        assert data[offset:offset + 4] == length
        end = offset + 4 + len(expected) + 16
        actual = SM4GCM(session).decrypt(index.to_bytes(12, "big"), data[offset + 4:end], context + length)
        assert actual == expected
        offset = end
    assert offset == len(data)


def test_concurrent_destination_creation(key, tmp_path, monkeypatch):
    source, target = tmp_path / "source", tmp_path / "target"
    source.write_bytes(seal(key, b"private"))
    link = envelope.os.link

    def racing_link(temp, destination):
        target.write_bytes(b"other writer")
        link(temp, destination)

    monkeypatch.setattr(envelope.os, "link", racing_link)
    with pytest.raises(FileExistsError):
        decrypt_file(key, source, target)
    assert target.read_bytes() == b"other writer"
    assert set(tmp_path.iterdir()) == {source, target}
