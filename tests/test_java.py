import os
import subprocess

import pytest

from pygmssl import SM2
from pygmssl.sm2 import SM2_DEFAULT_ID


@pytest.mark.skipif(not os.getenv("SM2_JAVA_CP"), reason="requires compiled Bouncy Castle verifier")
@pytest.mark.parametrize("identity", [SM2_DEFAULT_ID, b"interop-test"])
def test_java_verifies_python_signature(identity):
    pair = SM2.generate_new_pair()
    message = "跨语言 SM2".encode("utf-8")
    signer = SM2(pri_key=pair.pri_key)
    signature = signer.sign(message, id=identity)
    cmd = ["java", "-cp", os.environ["SM2_JAVA_CP"], "VerifySM2", pair.pub_key.hex(), identity.hex()]
    subprocess.run(cmd + [message.hex(), signature.hex()], check=True, timeout=30)
    invalid = subprocess.run(cmd + [(message + b"!").hex(), signature.hex()], timeout=30)
    assert invalid.returncode == 1
