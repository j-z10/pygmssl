from pathlib import Path

import pytest

from pygmssl import SM2, _native
from tests.test_sm2 import test_pub_key


@pytest.mark.parametrize("r,s", [
    (b"\x01", b"\x02"),
    (b"\x80" + bytes(31), b"\xff" * 32),
    (b"\x7f" * 32, b"\x80"),
])
def test_der_integer_widths(r, s):
    def integer(value):
        if value[0] >= 128:
            value = b"\x00" + value
        return bytes([2, len(value)]) + value

    values = integer(r) + integer(s)
    der = bytes([0x30, len(values)]) + values
    raw = r.rjust(32, b"\x00") + s.rjust(32, b"\x00")
    assert _native.signature_to_der(raw) == der
    assert _native.signature_to_raw(der) == raw


def test_legacy_signature_as_raw():
    sig = bytes.fromhex(Path(__file__).with_name("gmssl311.sig.hex").read_text())
    raw = _native.signature_to_raw(sig)
    assert SM2(pub_key=test_pub_key).verify(b"pygmssl compatibility", raw, asn1=True)
    assert _native.signature_to_der(raw) == sig
    with pytest.raises(ValueError):
        _native.signature_to_raw(sig + b"\x00")


@pytest.mark.parametrize("invalid", [b"", bytes(63), bytes(65)])
def test_reject_invalid_signature_formats(invalid):
    with pytest.raises(ValueError):
        _native.signature_to_der(invalid)
    with pytest.raises(ValueError):
        _native.signature_to_raw(invalid)


@pytest.mark.parametrize("convert", [_native.signature_to_raw, _native.signature_to_der])
def test_signature_conversion_requires_bytes(convert):
    with pytest.raises(TypeError):
        convert("not binary")


def test_reject_trailing_bytes_even_within_size_limit():
    der = bytes.fromhex("3006020101020102")
    assert len(_native.signature_to_raw(der)) == 64
    for invalid in (der + b"\x00", bytes(73)):
        with pytest.raises(ValueError):
            _native.signature_to_raw(invalid)
