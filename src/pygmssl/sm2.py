import base64
import os
import textwrap
from enum import StrEnum

from . import _native
from .exceptions import GmSSLException

SM2_DEFAULT_ID = b'1234567812345678'
SM2_MIN_SIGNATURE_SIZE = 8
SM2_MAX_SIGNATURE_SIZE = 72
SM2_MIN_PLAINTEXT_SIZE = 1
SM2_MAX_PLAINTEXT_SIZE = 255
SM2_MIN_CIPHERTEXT_SIZE = 45
SM2_MAX_CIPHERTEXT_SIZE = 366


class CiphertextFormat(StrEnum):
    DER = "DER"
    C1C3C2 = "C1C3C2"
    C1C2C3 = "C1C2C3"


def convert_ciphertext(data: bytes, source: str, target: str) -> bytes:
    """Convert SM2 ciphertext without a key. Raw C1 includes the 04 prefix."""
    source, target = CiphertextFormat(source), CiphertextFormat(target)
    if not isinstance(data, bytes):
        raise TypeError("expected ciphertext bytes")
    if source == CiphertextFormat.DER:
        raw = _native.ciphertext_der(data, False)
        der = data
    else:
        if not 98 <= len(data) <= 97 + SM2_MAX_PLAINTEXT_SIZE:
            raise ValueError("invalid raw SM2 ciphertext length")
        raw = data if source == CiphertextFormat.C1C3C2 else data[:65] + data[-32:] + data[65:-32]
        der = _native.ciphertext_der(raw, True)
    if target == CiphertextFormat.DER:
        return der
    if target == CiphertextFormat.C1C2C3:
        return raw[:65] + raw[97:] + raw[65:97]
    return raw


class SM2:
    def __init__(self, pub_key: bytes | None = None, pri_key: bytes | None = None):
        self._key = None
        self._private = False
        if pub_key is not None:
            self.set_pub(pub_key)
        if pri_key is not None:
            self.set_pri(pri_key)

    def set_pub(self, pub_key: bytes):
        if len(pub_key) == 65 and pub_key[0] == 4:
            pub_key = pub_key[1:]
        if len(pub_key) != 64:
            raise ValueError('SM2 public key must contain 64 bytes')
        if self._private:
            if pub_key != self.pub_key:
                raise ValueError('public key does not match private key')
            return
        self._key = _native.key_new(pub_key)

    def set_pri(self, pri_key: bytes):
        if len(pri_key) != 32:
            raise ValueError('SM2 private key must contain 32 bytes')
        key = _native.key_new(pri_key)
        if self._key is not None and not self._private and _native.key_bytes(key, False) != self.pub_key:
            raise ValueError('public key does not match private key')
        self._key = key
        self._private = True

    @classmethod
    def generate_new_pair(cls) -> 'SM2':
        obj = cls()
        obj._key = _native.key_new()
        obj._private = True
        return obj

    @property
    def pub_key(self) -> bytes:
        return _native.key_bytes(self._key, False)

    @property
    def pri_key(self) -> bytes:
        return _native.key_bytes(self._key, True)

    def compute_z(self, id: bytes = SM2_DEFAULT_ID) -> bytes:
        return _native.compute_z(self._key, id)

    def sign(self, data: bytes, id: bytes = SM2_DEFAULT_ID, asn1: bool = False) -> bytes:
        """Return DER by default, or raw 64-byte r || s with the legacy asn1=True flag."""
        try:
            sig = _native.signature(self._key, data, id)
        except RuntimeError as exc:
            raise GmSSLException(str(exc)) from exc
        return _native.signature_to_raw(sig) if asn1 else sig

    def verify(self, data: bytes, sig: bytes, id: bytes = SM2_DEFAULT_ID, asn1: bool = False) -> bool:
        if len(sig) == 64:
            if not asn1:
                raise ValueError('when sig is 64 bytes, asn1 flag must be true')
            sig = _native.signature_to_der(sig)
        try:
            return _native.signature(self._key, data, id, sig)
        except RuntimeError as exc:
            raise GmSSLException(str(exc)) from exc

    def _crypt(self, data: bytes, decrypt: bool) -> bytes:
        try:
            return _native.sm2_cipher(self._key, data, decrypt)
        except RuntimeError as exc:
            raise GmSSLException(str(exc)) from exc

    def encrypt(self, data: bytes, *, format: str = "DER") -> bytes:
        target = CiphertextFormat(format)
        der = self._crypt(data, False)
        return der if target == CiphertextFormat.DER else convert_ciphertext(der, "DER", target)

    def decrypt(self, data: bytes, *, format: str = "DER") -> bytes:
        if CiphertextFormat(format) != CiphertextFormat.DER:
            data = convert_ciphertext(data, format, "DER")
        return self._crypt(data, True)

    def _export_pem(self, label: str, *args: bytes) -> bytes:
        der = _native.key_encode(self._key, *args)
        body = base64.b64encode(der).decode('ascii')
        lines = [f'-----BEGIN {label}-----', *textwrap.wrap(body, 64), f'-----END {label}-----', '']
        return os.linesep.join(lines).encode('ascii')

    def export_private_key_to_encrypted_pem(self, password: bytes) -> bytes:
        return self._export_pem('ENCRYPTED PRIVATE KEY', password)

    def export_public_key_to_pem(self) -> bytes:
        return self._export_pem('PUBLIC KEY')

    @staticmethod
    def _decode(pem: bytes, label: str, *args: bytes) -> bytes:
        lines = pem.strip().splitlines()
        if (len(lines) < 3 or lines[0] != f'-----BEGIN {label}-----'.encode('ascii')
                or lines[-1] != f'-----END {label}-----'.encode('ascii')):
            raise ValueError(f'invalid {label} PEM')
        return _native.key_decode(base64.b64decode(b''.join(lines[1:-1]), validate=True), *args)

    @classmethod
    def import_private_key_from_encrypted_pem(cls, pem: bytes, password: bytes) -> 'SM2':
        return cls(pri_key=cls._decode(pem, 'ENCRYPTED PRIVATE KEY', password))

    @classmethod
    def import_public_key_from_pem(cls, pem: bytes) -> 'SM2':
        return cls(pub_key=cls._decode(pem, 'PUBLIC KEY'))

    def export_public_key_to_der(self) -> bytes:
        return _native.key_encode(self._key)

    @classmethod
    def import_public_key_from_der(cls, der: bytes) -> 'SM2':
        return cls(pub_key=_native.key_decode(der))

    def export_private_key_to_der(self, *, password: bytes | None) -> bytes:
        """Export PKCS#8. Explicit password=None selects unencrypted DER."""
        if password is None:
            return _native.key_encode(self._key, b"", True)
        if not password:
            raise ValueError("use None explicitly for plaintext DER")
        return _native.key_encode(self._key, password)

    @classmethod
    def import_private_key_from_der(cls, der: bytes, *, password: bytes | None) -> 'SM2':
        if password is None:
            return cls(pri_key=_native.key_decode(der, b"", True))
        return cls(pri_key=_native.key_decode(der, password))

    def ecdh(self, peer: 'SM2') -> bytes:
        """Return the 32-byte shared secret, before protocol-specific key derivation."""
        return _native.ecdh(self._key, peer._key)

    def signer(self, id: bytes = SM2_DEFAULT_ID, asn1: bool = False) -> 'Signer':
        return Signer(_native.stream_new(self._key, id, False), asn1)

    def verifier(self, id: bytes = SM2_DEFAULT_ID, asn1: bool = False) -> 'Verifier':
        return Verifier(_native.stream_new(self._key, id, True), asn1)


class _Stream:
    def __init__(self, context, raw: bool):
        self._context = context
        self._raw = raw

    def update(self, data: bytes) -> None:
        _native.stream_update(self._context, data)


class Signer(_Stream):
    def finalize(self) -> bytes:
        signature = _native.stream_finish(self._context)
        return _native.signature_to_raw(signature) if self._raw else signature


class Verifier(_Stream):
    def finalize(self, signature: bytes) -> bool:
        if self._raw:
            signature = _native.signature_to_der(signature)
        return _native.stream_finish(self._context, signature)
