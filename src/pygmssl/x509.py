"""Read SM2 certificates without making a trust decision."""
import base64
from dataclasses import dataclass
from datetime import datetime, timezone

from . import _native
from .sm2 import SM2


@dataclass(frozen=True)
class Certificate:
    version: int
    serial_number: int
    not_before: datetime
    not_after: datetime
    subject: bytes
    issuer: bytes
    public_key: SM2

    @classmethod
    def from_der(cls, der: bytes) -> "Certificate":
        version, serial, start, end, subject, issuer, pub = _native.certificate(der)
        return cls(version, int.from_bytes(serial, "big"), datetime.fromtimestamp(start, timezone.utc),
                   datetime.fromtimestamp(end, timezone.utc), subject, issuer, SM2(pub_key=pub))

    @classmethod
    def from_pem(cls, pem: bytes) -> "Certificate":
        lines = pem.strip().splitlines()
        if len(lines) < 3 or lines[0] != b"-----BEGIN CERTIFICATE-----" or lines[-1] != b"-----END CERTIFICATE-----":
            raise ValueError("expected one PEM certificate")
        return cls.from_der(base64.b64decode(b"".join(lines[1:-1]), validate=True))
