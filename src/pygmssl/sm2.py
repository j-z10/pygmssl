import base64
import os
import textwrap

from Cryptodome.Util.asn1 import DerSequence

from . import _native
from .exceptions import GmSSLException

SM2_DEFAULT_ID = b'1234567812345678'
SM2_MIN_SIGNATURE_SIZE = 8
SM2_MAX_SIGNATURE_SIZE = 72
SM2_MIN_PLAINTEXT_SIZE = 1
SM2_MAX_PLAINTEXT_SIZE = 255
SM2_MIN_CIPHERTEXT_SIZE = 45
SM2_MAX_CIPHERTEXT_SIZE = 366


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
        if asn1:
            r, s = DerSequence().decode(sig)
            return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
        return sig

    def verify(self, data: bytes, sig: bytes, id: bytes = SM2_DEFAULT_ID, asn1: bool = False) -> bool:
        if len(sig) == 64:
            if not asn1:
                raise ValueError('when sig is 64 bytes, asn1 flag must be true')
            sig = DerSequence([int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')]).encode()
        try:
            return _native.signature(self._key, data, id, sig)
        except RuntimeError as exc:
            raise GmSSLException(str(exc)) from exc

    def _crypt(self, data: bytes, decrypt: bool) -> bytes:
        try:
            return _native.sm2_cipher(self._key, data, decrypt)
        except RuntimeError as exc:
            raise GmSSLException(str(exc)) from exc

    def encrypt(self, data: bytes) -> bytes:
        return self._crypt(data, False)

    def decrypt(self, data: bytes) -> bytes:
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
