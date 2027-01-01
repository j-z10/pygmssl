"""Single-recipient pygmssl envelopes. The wire format is documented in docs/envelope.md."""
import os
from io import BytesIO
from pathlib import Path
from secrets import token_bytes
from tempfile import NamedTemporaryFile
from typing import BinaryIO

from .exceptions import GmSSLException, InvalidTag
from .sm2 import SM2
from .sm3 import SM3
from .sm4 import SM4GCM

_MAGIC = b"PYGMSSL\x01"
_HEADER = len(_MAGIC) + 97 + 16  # raw SM2 C1C3C2 wrapping a 16-byte session key
_MAX_CHUNK = 16 * 1024 * 1024
_RECORDS = 1 << 32
_DEFAULT = 1024 * 1024


def _context(header: bytes, aad: bytes) -> bytes:
    if not isinstance(aad, bytes):
        raise TypeError("aad must be bytes")
    digest = SM3(header)
    digest.update(aad)
    return digest.digest()


def _seal(key: SM2, src: BinaryIO, dst: BinaryIO, aad: bytes, chunk_size: int):
    if not isinstance(chunk_size, int) or not 1 <= chunk_size <= _MAX_CHUNK:
        raise ValueError("chunk_size must be 1 to 16777216 bytes")
    session = token_bytes(16)
    header = _MAGIC + key.encrypt(session, format="C1C3C2")
    context = _context(header, aad)
    dst.write(header)
    cipher = SM4GCM(session)
    # A separate authenticated empty frame commits the stream length.
    for index in range(_RECORDS):
        block = src.read(chunk_size)
        size = len(block).to_bytes(4, "big")
        dst.write(size)
        dst.write(cipher.encrypt(index.to_bytes(12, "big"), block, context + size))
        if not block:
            return
    raise ValueError("too many envelope records")


def _open(key: SM2, src: BinaryIO, dst: BinaryIO, aad: bytes):
    header = src.read(_HEADER)
    if len(header) != _HEADER or not header.startswith(_MAGIC):
        raise InvalidTag("invalid envelope header")
    context = _context(header, aad)
    try:
        session = key.decrypt(header[len(_MAGIC):], format="C1C3C2")
    except (ValueError, GmSSLException) as exc:
        raise InvalidTag("cannot unwrap envelope key") from exc
    cipher = SM4GCM(session)
    for index in range(_RECORDS):
        size = src.read(4)
        n = int.from_bytes(size, "big")
        if len(size) != 4 or n > _MAX_CHUNK:
            raise InvalidTag("invalid envelope record length")
        sealed = src.read(n + 16)
        if len(sealed) != n + 16:
            raise InvalidTag("truncated envelope record")
        block = cipher.decrypt(index.to_bytes(12, "big"), sealed, context + size)
        if not n:
            if src.read(1):
                raise InvalidTag("unexpected trailing data")
            return
        dst.write(block)
    raise InvalidTag("too many envelope records")


def seal(recipient: SM2, data: bytes, *, aad: bytes = b"") -> bytes:
    """Encrypt a message for one SM2 public key with a fresh SM4-GCM key."""
    output = BytesIO()
    _seal(recipient, BytesIO(data), output, aad, _DEFAULT)
    return output.getvalue()


def unseal(recipient: SM2, data: bytes, *, aad: bytes = b"") -> bytes:
    """Authenticate and decrypt a complete envelope with the recipient's private key."""
    output = BytesIO()
    _open(recipient, BytesIO(data), output, aad)
    return output.getvalue()


def _file(operation, key, source, destination, *args):
    # Publish only a complete file. link() atomically refuses an existing destination.
    target = Path(destination)
    if target.exists():
        raise FileExistsError(target)
    with open(source, "rb") as src:
        tmp = NamedTemporaryFile(dir=target.parent, delete=False)
        try:
            with tmp:
                operation(key, src, tmp, *args)
            os.link(tmp.name, target)
        finally:
            os.unlink(tmp.name)


def encrypt_file(recipient: SM2, source: str | Path, destination: str | Path, *,
                 aad: bytes = b"", chunk_size: int = _DEFAULT) -> None:
    """Encrypt a file in bounded chunks. Destination must not exist."""
    _file(_seal, recipient, source, destination, aad, chunk_size)


def decrypt_file(recipient: SM2, source: str | Path, destination: str | Path, *, aad: bytes = b"") -> None:
    """Publish plaintext at a new path only after authenticating the entire file."""
    _file(_open, recipient, source, destination, aad)
