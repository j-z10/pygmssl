from ctypes import Structure, byref, c_char_p, c_size_t, c_uint8, c_uint32, string_at
from enum import Enum

from ._gm import _gm
from .exceptions import GmSSLException

SM4_KEY_SIZE = 16
SM4_BLOCK_SIZE = 16
SM4_NUM_ROUNDS = 32


class _SM4_KEY(Structure):
    _fields_ = [('rk', c_uint32 * SM4_NUM_ROUNDS)]


class MOD(str, Enum):
    CBC = 'CBC'


class SM4:
    def __init__(self, key: bytes, *, mode: MOD, iv: bytes):
        if mode != MOD.CBC:
            raise ValueError('unsupported SM4 mode')
        self.key = key
        self.iv = iv

    def _cbc(self, data: bytes, set_key, transform) -> bytes:
        if len(self.key) != SM4_KEY_SIZE or len(self.iv) != SM4_BLOCK_SIZE:
            raise ValueError('SM4-CBC requires a 16-byte key and IV')
        schedule = _SM4_KEY()
        set_key(byref(schedule), c_char_p(self.key))
        # CBC padding adds at most one block, including for an empty message.
        out = (c_uint8 * (len(data) + SM4_BLOCK_SIZE))()
        length = c_size_t()
        result = transform(byref(schedule), c_char_p(self.iv), c_char_p(data), c_size_t(len(data)),
                           byref(out), byref(length))
        if result != 1:
            raise GmSSLException('SM4-CBC operation failed')
        return string_at(out, length.value)

    def encrypt(self, data: bytes) -> bytes:
        return self._cbc(data, _gm.sm4_set_encrypt_key, _gm.sm4_cbc_padding_encrypt)

    def decrypt(self, encrypted_data: bytes) -> bytes:
        if not encrypted_data or len(encrypted_data) % SM4_BLOCK_SIZE:
            raise ValueError('SM4-CBC ciphertext must contain complete blocks')
        return self._cbc(encrypted_data, _gm.sm4_set_decrypt_key, _gm.sm4_cbc_padding_decrypt)
