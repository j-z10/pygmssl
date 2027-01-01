from enum import Enum

from . import _native
from .exceptions import GmSSLException, InvalidTag

SM4_KEY_SIZE = 16
SM4_BLOCK_SIZE = 16
SM4_NUM_ROUNDS = 32


class MOD(str, Enum):
    CBC = 'CBC'
    CTR = 'CTR'
    CFB = 'CFB'
    OFB = 'OFB'
    XTS = 'XTS'


_MODES = {MOD.CTR: 0, MOD.CFB: 1, MOD.OFB: 2, MOD.XTS: 3}


class SM4:
    def __init__(self, key: bytes, *, mode: MOD, iv: bytes):
        if mode != MOD.CBC and mode not in _MODES:
            raise ValueError('unsupported SM4 mode')
        self.mode = MOD(mode)
        self.key = key
        self.iv = iv

    def _crypt(self, data: bytes, decrypt: bool) -> bytes:
        try:
            if self.mode != MOD.CBC:
                return _native.transform(self.key, self.iv, data, _MODES[self.mode], decrypt)
            return _native.cbc(self.key, self.iv, data, decrypt)
        except RuntimeError as exc:
            raise GmSSLException(str(exc)) from exc

    def encrypt(self, data: bytes) -> bytes:
        return self._crypt(data, False)

    def decrypt(self, encrypted_data: bytes) -> bytes:
        return self._crypt(encrypted_data, True)

    def encryptor(self) -> 'CTRStream':
        if self.mode != MOD.CTR:
            raise ValueError("streaming requires MOD.CTR")
        return CTRStream(self.key, self.iv)

    decryptor = encryptor


class CTRStream:
    """Collect all update outputs and the final partial block."""

    def __init__(self, key: bytes, iv: bytes):
        self._ctx = _native.counter_new(key, iv)

    def update(self, data: bytes) -> bytes:
        return _native.counter_update(self._ctx, data)

    def finalize(self) -> bytes:
        return _native.counter_update(self._ctx)


class _AEAD:
    _ccm = False

    def __init__(self, key: bytes):
        if not isinstance(key, bytes) or len(key) != SM4_KEY_SIZE:
            raise ValueError("expected a 16-byte SM4 key")
        self._key = key

    def encrypt(self, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
        """Use a unique nonce per key. Returns ciphertext followed by a 16-byte tag."""
        return _native.aead(self._key, nonce, aad, data, self._ccm, False)

    def decrypt(self, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < 16:
            raise InvalidTag("missing authentication tag")
        try:
            return _native.aead(self._key, nonce, aad, data, self._ccm, True)
        except RuntimeError as exc:
            raise InvalidTag("SM4 authentication failed") from exc


class SM4GCM(_AEAD):
    """SM4-GCM with a 12-byte nonce and 16-byte tag."""


class SM4CCM(_AEAD):
    """SM4-CCM with a 7–13 byte nonce and 16-byte tag."""

    _ccm = True
