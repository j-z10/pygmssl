from . import _native

SM3_DIGEST_SIZE = 32
SM3_BLOCK_SIZE = 64
SM3_STATE_WORDS = 8
SM3_HMAC_SIZE = SM3_DIGEST_SIZE


class _Digest:
    def update(self, data: bytes):
        _native.hash_update(self._ctx, data)

    def digest(self) -> bytes:
        return _native.hash_digest(self._ctx)

    def hexdigest(self) -> str:
        return self.digest().hex()


class SM3(_Digest):
    def __init__(self, data: bytes | None = None):
        self._ctx = _native.hash_new()
        if data is not None:
            self.update(data)

    @classmethod
    def hash_with_sm2(cls, data: bytes, pub_key: bytes, id: bytes | None = None) -> 'SM3':
        from .sm2 import SM2
        sm2 = SM2(pub_key=pub_key)
        z = sm2.compute_z(id=id) if id else sm2.compute_z()
        s3 = SM3(z)
        s3.update(data)
        return s3


class SM3HMAC(_Digest):
    def __init__(self, key: bytes, data: bytes | None = None):
        self._ctx = _native.hash_new(key)
        if data is not None:
            self.update(data)
