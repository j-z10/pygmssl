import base64
from ctypes import byref, c_uint8, c_size_t, Structure, c_char_p, pointer, POINTER
import functools
import os
import textwrap
from typing import Callable, Literal, Concatenate, Self, ParamSpec, TypeVar

from Cryptodome.Util.asn1 import DerSequence

from ._gm import _gm
from .exceptions import GmSSLException
from .sm3 import _SM3CTX

P = ParamSpec('P')
R = TypeVar('R')

SM2_DEFAULT_ID = b'1234567812345678'
SM2_MIN_SIGNATURE_SIZE = 8
SM2_MAX_SIGNATURE_SIZE = 72
SM2_MIN_PLAINTEXT_SIZE = 1
SM2_MAX_PLAINTEXT_SIZE = 255
SM2_MIN_CIPHERTEXT_SIZE = 45
SM2_MAX_CIPHERTEXT_SIZE = 366


class _SM2_POINT(Structure):
    _fields_ = [
        ('x', c_uint8 * 32),
        ('y', c_uint8 * 32),
    ]


class _SM2_KEY(Structure):
    _fields_ = [
        ('pub', _SM2_POINT),
        ('pri', c_uint8 * 32),
    ]


class _SM2_SIGN_CTX(Structure):
    _fields_ = [
        ('sm3_ctx', _SM3CTX),
        ('key', _SM2_KEY)
    ]


class SM2:
    def __init__(self, pub_key: bytes | None = None, pri_key: bytes | None = None):
        self._sm2_key = _SM2_KEY()
        self._has_pub = self._has_pri = False
        if pub_key and len(pub_key) == 65 and pub_key[0] == 4:
            # if 65 bytes, 0x04 + pub.x + pub.y
            pub_key = pub_key[1:]
        if pub_key:
            self.set_pub(pub_key)
        if pri_key:
            self.set_pri(pri_key)

    def set_pub(self, pub_key: bytes):
        if len(pub_key) != 64:
            raise ValueError('the length of sm2 public key should be 64 bytes')
        if self._has_pri and pub_key != self.pub_key:
            raise ValueError('public key does not match private key')
        self._sm2_key.pub.x[:32] = pub_key[:32]
        self._sm2_key.pub.y[:32] = pub_key[32:64]
        self._has_pub = True

    def set_pri(self, pri_key: bytes):
        if len(pri_key) != 32:
            raise ValueError('the length of sm2 private key should be 32 bytes')
        # SM2 includes the public key in ZA, even when signing with a private key alone.
        key = _SM2_KEY()
        if _gm.sm2_key_set_private_key(byref(key), c_char_p(pri_key)) != 1:
            raise ValueError('invalid SM2 private key')
        if self._has_pub and not self._has_pri and bytes(key.pub) != self.pub_key:
            raise ValueError('public key does not match private key')
        self._sm2_key = key
        self._has_pub = self._has_pri = True

    @staticmethod
    def check(field: Literal['_has_pri'] | Literal['_has_pub']):
        def _func(fn: Callable[Concatenate[Self, P], R]):
            @functools.wraps(fn)
            def wrapper(self: Self, *args: P.args, **kwargs: P.kwargs) -> R:
                if not getattr(self, field):
                    raise ValueError(f'{field} not set')
                return fn(self, *args, **kwargs)
            return wrapper
        return _func

    @classmethod
    def generate_new_pair(cls) -> 'SM2':
        obj = cls()
        if _gm.sm2_key_generate(byref(obj._sm2_key)) != 1:
            raise GmSSLException('sm2_key_generate failed')
        obj._has_pri = obj._has_pub = True
        return obj

    @property
    @check('_has_pub')
    def pub_key(self: 'SM2') -> bytes:
        return bytes(self._sm2_key.pub)

    @property
    @check('_has_pri')
    def pri_key(self) -> bytes:
        return bytes(self._sm2_key.pri)

    @check('_has_pub')
    def compute_z(self, id: bytes = SM2_DEFAULT_ID) -> bytes:
        z = (c_uint8 * 32)()
        _gm.sm2_compute_z(byref(z), byref(self._sm2_key.pub), c_char_p(id), len(id))
        return bytes(z)

    @check('_has_pri')
    def sign(self, data: bytes, id: bytes = SM2_DEFAULT_ID, asn1: bool = False) -> bytes:
        """Return DER by default, or raw 64-byte r || s with the legacy asn1=True flag."""
        _sign_ctx = _SM2_SIGN_CTX()
        if _gm.sm2_sign_init(byref(_sign_ctx), byref(self._sm2_key), c_char_p(id), len(id)) != 1:
            raise ValueError('SM2 ID must contain 1 to 8191 bytes')
        if data and _gm.sm2_sign_update(byref(_sign_ctx), c_char_p(data), c_size_t(len(data))) != 1:
            raise GmSSLException('sm2_sign_update failed')
        sigdst = (c_uint8 * SM2_MAX_SIGNATURE_SIZE)()
        sigdst_len = c_size_t()
        if _gm.sm2_sign_finish(byref(_sign_ctx), byref(sigdst), byref(sigdst_len)) != 1:
            raise GmSSLException('sm2_sign_finish failed')
        sig = bytes(sigdst[:sigdst_len.value])
        if asn1:
            _k = DerSequence()
            _k.decode(sig)
            sig = bytes(_k[0].to_bytes(32, 'big') + _k[1].to_bytes(32, 'big'))  # type: ignore
        return sig

    @check('_has_pub')
    def verify(self, data: bytes, sig: bytes, id: bytes = SM2_DEFAULT_ID, asn1: bool = False) -> bool:
        if len(sig) == 64:
            if not asn1:
                raise ValueError('when sig is 64 bytes, asn1 flag must be true')
            # Convert raw r || s to DER for GmSSL.
            _k = DerSequence()
            _k.append(int.from_bytes(sig[:32], 'big'))  # type: ignore
            _k.append(int.from_bytes(sig[32:], 'big'))  # type: ignore
            sig = _k.encode()
        _verify_ctx = _SM2_SIGN_CTX()
        if _gm.sm2_verify_init(byref(_verify_ctx), byref(self._sm2_key), c_char_p(id), len(id)) != 1:
            raise ValueError('SM2 ID must contain 1 to 8191 bytes')
        if data and _gm.sm2_verify_update(byref(_verify_ctx), c_char_p(data), c_size_t(len(data))) != 1:
            raise GmSSLException('sm2_verify_update failed')
        ret = _gm.sm2_verify_finish(byref(_verify_ctx), c_char_p(sig), len(sig))
        return ret == 1

    @check('_has_pub')
    def encrypt(self, data: bytes) -> bytes:
        if not SM2_MIN_PLAINTEXT_SIZE <= len(data) <= SM2_MAX_PLAINTEXT_SIZE:
            raise ValueError('invalid SM2 plaintext length')
        out = (c_uint8 * SM2_MAX_CIPHERTEXT_SIZE)()
        length = c_size_t()
        if _gm.sm2_encrypt(byref(self._sm2_key), c_char_p(data), len(data), byref(out), byref(length)) != 1:
            raise GmSSLException('sm2_encrypt failed')
        return bytes(out[:length.value])

    @check('_has_pri')
    def decrypt(self, data: bytes) -> bytes:
        if not SM2_MIN_CIPHERTEXT_SIZE <= len(data) <= SM2_MAX_CIPHERTEXT_SIZE:
            raise ValueError('invalid SM2 ciphertext length')
        out = (c_uint8 * SM2_MAX_PLAINTEXT_SIZE)()
        length = c_size_t()
        if _gm.sm2_decrypt(byref(self._sm2_key), c_char_p(data), len(data), byref(out), byref(length)) != 1:
            raise GmSSLException('sm2_decrypt failed')
        return bytes(out[:length.value])

    def _export_pem(self, label: str, encode: Callable, *args) -> bytes:
        # GmSSL advances the output pointer. Keep the original buffer to read the DER.
        buf = (c_uint8 * 4096)()
        cursor = pointer(buf)
        length = c_size_t()
        if encode(byref(self._sm2_key), *args, byref(cursor), byref(length)) != 1:
            raise GmSSLException(f'cannot encode {label}')
        body = base64.b64encode(bytes(buf[:length.value])).decode('ascii')
        lines = [f'-----BEGIN {label}-----', *textwrap.wrap(body, 64), f'-----END {label}-----', '']
        return os.linesep.join(lines).encode('ascii')

    @check('_has_pri')
    def export_private_key_to_encrypted_pem(self, password: bytes) -> bytes:
        return self._export_pem('ENCRYPTED PRIVATE KEY', _gm.sm2_private_key_info_encrypt_to_der, c_char_p(password))

    @check('_has_pub')
    def export_public_key_to_pem(self) -> bytes:
        return self._export_pem('PUBLIC KEY', _gm.sm2_public_key_info_to_der)

    @classmethod
    def _import_pem(cls, pem: bytes, label: str, decode: Callable, *args) -> 'SM2':
        lines = pem.strip().splitlines()
        if (len(lines) < 3 or lines[0] != f'-----BEGIN {label}-----'.encode('ascii')
                or lines[-1] != f'-----END {label}-----'.encode('ascii')):
            raise ValueError(f'invalid {label} PEM')
        der = base64.b64decode(b''.join(lines[1:-1]), validate=True)
        cursor = c_char_p(der)
        remaining = c_size_t(len(der))
        obj = cls()
        result = decode(byref(obj._sm2_key), *args, byref(cursor), byref(remaining))
        if result != 1 or remaining.value:
            raise ValueError(f'cannot decode {label}')
        obj._has_pub = True
        return obj

    @classmethod
    def import_private_key_from_encrypted_pem(cls, pem: bytes, password: bytes) -> 'SM2':
        attrs = POINTER(c_uint8)()
        attrs_len = c_size_t()
        obj = cls._import_pem(pem, 'ENCRYPTED PRIVATE KEY', _gm.sm2_private_key_info_decrypt_from_der,
                              byref(attrs), byref(attrs_len), c_char_p(password))
        obj._has_pri = True
        return obj

    @classmethod
    def import_public_key_from_pem(cls, pem: bytes) -> 'SM2':
        return cls._import_pem(pem, 'PUBLIC KEY', _gm.sm2_public_key_info_from_der)
