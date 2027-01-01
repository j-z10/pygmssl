from enum import Enum

from . import _native
from .exceptions import GmSSLException

SM4_KEY_SIZE = 16
SM4_BLOCK_SIZE = 16
SM4_NUM_ROUNDS = 32


class MOD(str, Enum):
    CBC = 'CBC'


class SM4:
    def __init__(self, key: bytes, *, mode: MOD, iv: bytes):
        if mode != MOD.CBC:
            raise ValueError('unsupported SM4 mode')
        self.key = key
        self.iv = iv

    def _cbc(self, data: bytes, decrypt: bool) -> bytes:
        try:
            return _native.cbc(self.key, self.iv, data, decrypt)
        except RuntimeError as exc:
            raise GmSSLException(str(exc)) from exc

    def encrypt(self, data: bytes) -> bytes:
        return self._cbc(data, False)

    def decrypt(self, encrypted_data: bytes) -> bytes:
        return self._cbc(encrypted_data, True)
