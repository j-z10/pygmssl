# pygmssl 0.4.0 API 与示例

[安装与版本检查](install.md) · [功能范围](gmssl-coverage.md)

每段 Python 示例可以单独运行。消息、密钥、签名和密文均使用 bytes。字符串先按双方约定的编码转换，长度按字节计算。

## SM2 签名与 Java 验签

```python
from pygmssl import SM2

key = SM2.generate_new_pair()
peer = SM2(pub_key=key.pub_key)
message = "订单已确认".encode("utf-8")
identity = b"order-service"
der = key.sign(message, id=identity)
assert peer.verify(message, der, id=identity)
assert not peer.verify(message + b"!", der, id=identity)

raw = key.sign(message, id=identity, asn1=True)
assert len(raw) == 64
assert peer.verify(message, raw, id=identity, asn1=True)
```

- 默认 ID 为 `b"1234567812345678"`，可传 1–8191 字节的自定义 ID。两端使用相同的 ID 和原始消息字节，不要事先做 SM3。
- 默认返回 ASN.1 DER 签名，适用于 Bouncy Castle 默认 SM2Signer。历史参数 `asn1=True` 表示固定 64 字节的原始 r || s。通过十六进制或 Base64 传递时，接收端先还原成字节。
- `pub_key` 为 64 字节 x || y。构造函数也能接收带 0x04 前缀的 65 字节公钥。Java 示例会加上这个前缀。
- [Java 验签程序](../tests/java/VerifySM2.java) 和 [Python 调用示例](../tests/test_java.py) 使用 JDK 17+ 和 Bouncy Castle 1.83。命令行参数依次为公钥、ID、消息和 DER 签名的十六进制字符串。
- `SM2(pri_key=...)` 接收 32 字节私钥并推导公钥。调用 `set_pri()` 更换已有私钥时，公钥同步更新。`set_pub()` 不接受与已有私钥不匹配的公钥。

## 加密私钥 PEM 与公钥 PEM

```python
import secrets
from pygmssl import SM2

key = SM2.generate_new_pair()
password = secrets.token_hex(24).encode("ascii")
private_pem = key.export_private_key_to_encrypted_pem(password)
public_pem = key.export_public_key_to_pem()
signer = SM2.import_private_key_from_encrypted_pem(private_pem, password)
verifier = SM2.import_public_key_from_pem(public_pem)
assert verifier.verify(b"hello", signer.sign(b"hello"))
```

以上在内存中演示。需要持久化时，用二进制方式保存 PEM，单独保管密码。示例的随机密码随进程结束丢失。不要打印私钥或密码。密码错误或 PEM 格式无效时捕获 ValueError。

## SM2 短消息加解密

```python
from pygmssl import SM2

recipient = SM2.generate_new_pair()
sender = SM2(pub_key=recipient.pub_key)
ciphertext = sender.encrypt(b"hello")
assert recipient.decrypt(ciphertext) == b"hello"
```

明文限制为 1–255 字节。密文是二进制 DER，和对端约定格式时需区分裸拼接格式。

## SM3 摘要和 ZA

```python
from pygmssl import SM2, SM3

digest = SM3(b"a")
digest.update(b"bc")
assert digest.hexdigest() == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
assert digest.digest() == SM3(b"abc").digest()

key = SM2.generate_new_pair()
with_za = SM3.hash_with_sm2(b"abc", key.pub_key)
assert with_za.digest() == SM3(key.compute_z() + b"abc").digest()
```

digest() 返回 32 字节，hexdigest() 返回 64 个十六进制字符。hash_with_sm2 和 compute_z 都可以指定 id。

## HMAC-SM3

```python
import hmac
import secrets
from pygmssl.sm3 import SM3HMAC

key = secrets.token_bytes(32)
tag = SM3HMAC(key=key, data=b"hello").digest()
check = SM3HMAC(key=key)
check.update(b"he")
check.update(b"llo")
assert hmac.compare_digest(tag, check.digest())
```

## SM4-CBC

```python
import secrets
from pygmssl.sm4 import SM4, MOD

key = secrets.token_bytes(16)
iv = secrets.token_bytes(16)
encrypted = SM4(key, mode=MOD.CBC, iv=iv).encrypt(b"hello")
assert SM4(key, mode=MOD.CBC, iv=iv).decrypt(encrypted) == b"hello"
```

密钥与 IV 各 16 字节。每次加密使用新的随机 IV，解密时传入对应 IV。接口自动处理填充，密文不含 IV。CBC 本身不提供消息认证，解密成功不能证明消息未被篡改。

## 0.3.0 新接口

### SM4-GCM 和 CCM

```python
from secrets import token_bytes
from pygmssl import SM4CCM
from pygmssl.exceptions import InvalidTag

cipher = SM4CCM(token_bytes(16))
nonce = token_bytes(12)
sealed = cipher.encrypt(nonce, b"secret", b"header")
assert cipher.decrypt(nonce, sealed, b"header") == b"secret"
try:
    cipher.decrypt(nonce, sealed, b"changed")
except InvalidTag:
    print("认证失败，拒绝消息")
```

`SM4GCM` 用法见 [README](../README.md)。两者均使用 16 字节密钥，同一密钥下不能重复使用 nonce。GCM 的 nonce 为 12 字节，CCM 为 7 至 13 字节，CCM 消息必须短于 2 的 `8 * (15 - len(nonce))` 次方字节。可选的 aad 默认为空，最多 16 MiB，只认证、不加密。返回值为密文拼接 16 字节标签，不含 nonce 或 aad。认证失败时不会返回明文。

### SM4-CTR 分块处理

```python
from secrets import token_bytes
from pygmssl.sm4 import SM4, MOD

cipher = SM4(token_bytes(16), mode=MOD.CTR, iv=token_bytes(12) + bytes(4))
enc = cipher.encryptor()
sealed = enc.update(b"a" * 17) + enc.update(b"bc") + enc.finalize()
dec = cipher.decryptor()
assert dec.update(sealed) + dec.finalize() == b"a" * 17 + b"bc"
```

每个流只能结束一次，记得收集 finalize 返回的尾块。同一密钥下各消息的计数器范围不得重叠。CTR、CFB128 和 OFB 都可按 CBC 示例使用 encrypt / decrypt，分别传入 MOD.CTR、MOD.CFB、MOD.OFB 和新的 16 字节 IV，无填充。MOD.XTS 每次处理一个至少 16 字节的存储单元，使用两把独立的 16 字节密钥拼接为 32 字节，iv 为该单元的 16 字节 tweak。这些模式均不提供认证。

### SM2 分块签名与 DER

```python
from secrets import token_hex
from pygmssl import SM2

pair = SM2.generate_new_pair()
password = token_hex(24).encode()
der = pair.export_private_key_to_der(password=password)
signer = SM2.import_private_key_from_der(der, password=password).signer()
signer.update(b"hello ")
signer.update(b"world")
signature = signer.finalize()
verifier = SM2.import_public_key_from_der(pair.export_public_key_to_der()).verifier()
verifier.update(b"hello world")
assert verifier.finalize(signature)
```

公钥格式为 SubjectPublicKeyInfo，私钥为 PKCS#8。显式传入 password=None 表示明文私钥，避免将明文私钥写入磁盘。signer 和 verifier 支持与单次签名相同的 id 和 asn1 参数，结束后不可复用。

### X.509 证书

从 `pygmssl.x509` 导入 `Certificate`，用 `Certificate.from_pem(pem_bytes)` 或 `Certificate.from_der(der_bytes)` 读取单张 SM2 证书。通过 `cert.public_key.verify(message, signature)` 验签。字段包括 version、serial_number、UTC 时间 not_before 和 not_after，以及 subject 和 issuer 的 Name 编码内容（bytes）。解析不会验证证书签名、有效期、用途、吊销状态或信任链。请先通过可信渠道核验身份和公钥。

### ECDH 和 SM3 密钥派生

```python
from secrets import token_bytes
from pygmssl import SM2
from pygmssl.sm3 import hkdf, kdf, pbkdf2

a, b = SM2.generate_new_pair(), SM2.generate_new_pair()
secret = a.ecdh(SM2(pub_key=b.pub_key))
assert secret == b.ecdh(SM2(pub_key=a.pub_key))
session_key = hkdf(secret, 16, salt=token_bytes(16), info=b"example-v1")
assert len(session_key) == 16
assert len(kdf(b"protocol input", 48)) == 48
assert len(pbkdf2(b"example password", token_bytes(16), iterations=100000)) == 32
```

ecdh 返回共享点的 32 字节横坐标。实际协议还需要认证对端公钥，约定派生参数和上下文。请按协议选择派生方式，三者不可互换。输出长度单位为字节，最小为 1。SM3 计数器 KDF 与 PBKDF2-HMAC-SM3 最长 16 MiB，HKDF-SM3 最长 8160 字节。PBKDF2 的 salt 为 1 至 64 字节，迭代次数为 10000 至 16777215，默认输出 32 字节。示例迭代次数仅演示用法。

## 0.4.0 新接口

### SM2 密文格式与 Java

```python
from pygmssl import SM2, CiphertextFormat, convert_ciphertext

key = SM2.generate_new_pair()
peer = SM2(pub_key=key.pub_key)
der = peer.encrypt(b"hello")
modern = convert_ciphertext(der, "DER", "C1C3C2")
legacy = convert_ciphertext(modern, "C1C3C2", "C1C2C3")
assert key.decrypt(legacy, format="C1C2C3") == b"hello"
assert key.decrypt(modern, format=CiphertextFormat.C1C3C2) == b"hello"
assert convert_ciphertext(legacy, "C1C2C3", "DER") == der
```

`encrypt` 和 `decrypt` 的关键字参数 `format` 默认是 DER。DER 为 ASN.1 序列 x、y、C3、C2。两种裸格式均要求 65 字节未压缩 C1（04 前缀与各 32 字节的 x、y），C3 为 32 字节摘要，C2 为 1 至 255 字节密文。必须明确选择顺序。转换只检查编码和点，不能代替解密时的完整性校验。

与 Java 对接时先约定原始字节和顺序。例如 Python 使用 `peer.encrypt(data, format="C1C3C2")`，Bouncy Castle 使用 `new SM2Engine(SM2Engine.Mode.C1C3C2)`，Hutool 使用 `sm2.setMode(SM2Engine.Mode.C1C3C2)`。旧接口若采用 C1C2C3，两端都切换。见 [Java 双向测试代码](../tests/java/CipherSM2.java)。

### 数字信封与大文件

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from pygmssl import SM2, seal, unseal, encrypt_file, decrypt_file

recipient = SM2.generate_new_pair()
public = SM2(pub_key=recipient.pub_key)
data = b"invoice" * 1000
sealed = seal(public, data, aad=b"invoice-42")
assert unseal(recipient, sealed, aad=b"invoice-42") == data

with TemporaryDirectory() as directory:
    source, encrypted, restored = [Path(directory) / name for name in ("in", "sealed", "out")]
    source.write_bytes(data)
    encrypt_file(public, source, encrypted, chunk_size=1024, aad=b"invoice-42")
    decrypt_file(recipient, encrypted, restored, aad=b"invoice-42")
    assert restored.read_bytes() == data
```

大文件直接传入路径，避免将整个文件读进内存。每个信封使用新的 SM4-GCM 密钥，用 SM2 包装。双方传入相同的 aad。解密时全文件认证通过后才创建目标文件，拒绝覆盖。需要支持硬链接的文件系统。信封不验证发送人身份。详见[信封格式与限制](envelope.md)。

## 失败处理

长度、密钥、ID 或编码有误时可能抛出 ValueError。原生签名、验签初始化或加解密操作失败时捕获 `pygmssl.exceptions.GmSSLException`。验签结果为 False 时拒绝这条消息。不要依赖示例中的 assert 实现业务校验，因为 Python 优化模式可跳过断言。
