import os
import subprocess

import pytest

from pygmssl import SM2, _native
from pygmssl.sm2 import SM2_DEFAULT_ID


@pytest.mark.skipif(not os.getenv("SM2_JAVA_CP"), reason="requires compiled Bouncy Castle verifier")
@pytest.mark.parametrize("identity", [SM2_DEFAULT_ID, b"interop-test"])
@pytest.mark.parametrize("raw", [False, True])
@pytest.mark.parametrize("streamed", [False, True])
def test_java_verifies_python_signature(identity, raw, streamed):
    pair = SM2.generate_new_pair()
    message = "跨语言 SM2".encode("utf-8")
    signer = SM2(pri_key=pair.pri_key)
    if streamed:
        ctx = signer.signer(id=identity, asn1=raw)
        ctx.update(message[:5])
        ctx.update(message[5:])
        signature = ctx.finalize()
    else:
        signature = signer.sign(message, id=identity, asn1=raw)
    if raw:
        signature = _native.signature_to_der(signature)
    cmd = ["java", "-cp", os.environ["SM2_JAVA_CP"], "VerifySM2", pair.pub_key.hex(), identity.hex()]
    subprocess.run(cmd + [message.hex(), signature.hex()], check=True, timeout=30)
    invalid = subprocess.run(cmd + [(message + b"!").hex(), signature.hex()], timeout=30)
    assert invalid.returncode == 1


@pytest.mark.skipif(not os.getenv("SM2_JAVA_CP"), reason="requires Java SM2 fixtures")
@pytest.mark.parametrize("provider", ["bc", "hutool"])
@pytest.mark.parametrize("mode", ["C1C3C2", "C1C2C3"])
def test_java_encryption_round_trip(provider, mode):
    key = SM2.generate_new_pair()
    data = b"\0" + "Java 双向国密".encode() + bytes(range(128))
    encrypted = SM2(pub_key=key.pub_key).encrypt(data, format=mode)
    cmd = ["java", "-cp", os.environ["SM2_JAVA_CP"], "CipherSM2", key.pub_key.hex(), mode, encrypted.hex(), provider]
    output = subprocess.run(cmd, input=key.pri_key, stdout=subprocess.PIPE, check=True, timeout=30)
    reply = bytes.fromhex(output.stdout.decode().strip())
    assert reply != encrypted
    assert key.decrypt(reply, format=mode) == data
