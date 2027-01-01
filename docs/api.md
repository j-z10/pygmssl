# pygmssl 0.2.x API 与示例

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

## 失败处理

长度、密钥、ID 或编码有误时可能抛出 ValueError。原生签名、验签初始化或加解密操作失败时捕获 `pygmssl.exceptions.GmSSLException`。验签结果为 False 时拒绝这条消息。不要依赖示例中的 assert 实现业务校验，因为 Python 优化模式可跳过断言。
