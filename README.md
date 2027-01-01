# pygmssl · GmSSL for Python | Python 国密算法库

[![CI](https://github.com/j-z10/pygmssl/actions/workflows/unittest.yml/badge.svg?branch=main)](https://github.com/j-z10/pygmssl/actions/workflows/unittest.yml)
[![Coverage](https://codecov.io/gh/j-z10/pygmssl/branch/main/graph/badge.svg)](https://app.codecov.io/gh/j-z10/pygmssl)
[![PyPI](https://img.shields.io/pypi/v/pygmssl.svg)](https://pypi.org/project/pygmssl/)
[![Downloads](https://img.shields.io/pypi/dm/pygmssl.svg)](https://pypi.org/project/pygmssl/#files)

Use **SM2** to sign, verify and encrypt short messages in Python, **SM3** and **HMAC-SM3** for digests and message authentication, and **SM4-CBC** for block encryption. Native wheels bundle GmSSL for Linux, macOS and Windows. Starting with 0.2.1, the wheel requires no additional Python packages at runtime.

pygmssl 支持 SM2 签名验签与短消息加解密、SM3 摘要、HMAC-SM3 和 SM4-CBC。
从 0.2.0 起，预编译 wheel 内置 [GmSSL 3.2.0](https://github.com/guanzhi/GmSSL/releases/tag/v3.2.0)，无需手动安装 GmSSL 或配置动态库路径。

[安装与升级](https://github.com/j-z10/pygmssl/blob/main/docs/install.md) · [API 与示例](https://github.com/j-z10/pygmssl/blob/main/docs/api.md) · [功能对照](https://github.com/j-z10/pygmssl/blob/main/docs/gmssl-coverage.md) · [构建、测试与发布](https://github.com/j-z10/pygmssl/blob/main/docs/development.md)

## Installation · 安装

Use standard CPython 3.11–3.14. Install the wheel with pip in a virtual environment. A separate GmSSL installation is unnecessary.

使用标准 CPython 3.11–3.14，在虚拟环境中运行：

```bash
python -m pip install -U pygmssl
python -c "import pygmssl as gm; print(gm.__version__, gm.get_gmssl_version_str())"
```

输出依次为 Python 包版本和内置 GmSSL 版本。0.2.0 使用 pycryptodomex 转换签名格式，0.2.1 源码已改用内置 GmSSL。
Linux 和 macOS 提供 x86_64、ARM64 安装包，Windows 提供 x64 安装包。
只想使用预编译包时，加上 `--only-binary=:all:`。其他环境见[源码安装](https://github.com/j-z10/pygmssl/blob/main/docs/install.md)。

## SM3 hashing · 计算摘要

```python
from pygmssl import SM3

digest = SM3(b"abc").hexdigest()
assert digest == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
```

## SM2 signing and verification · 签名与验签

Sign the original bytes. Share the public key with the verifier. The default DER signature format works with Java Bouncy Castle’s SM2Signer when both sides use the same user ID.

```python
from pygmssl import SM2

message = "你好，国密".encode("utf-8")
signer = SM2.generate_new_pair()
signature = signer.sign(message)

# 接收方只需要公钥、原始消息和签名
verifier = SM2(pub_key=signer.pub_key)
if not verifier.verify(message, signature):
    raise ValueError("验签失败")
print("验签通过")
```

每次运行示例都会生成新密钥。需要保存密钥、对接 Java 或计算摘要时，查看 [API 示例](https://github.com/j-z10/pygmssl/blob/main/docs/api.md)。

## SM4 authenticated encryption · 认证加密

Version 0.3.0 adds SM4-GCM and CCM, CTR streaming, CFB, OFB, XTS, SM3 key derivation, streaming SM2 signatures, DER keys, ECDH and X.509 public key extraction.

以下新接口要求 pygmssl 0.3.0 或更高版本。若安装的是 0.2.1，请从仓库根目录运行 `python -m pip install .` 构建新版。每次加密都要保证同一密钥下的 nonce 唯一。

```python
from secrets import token_bytes
from pygmssl import SM4GCM

cipher = SM4GCM(token_bytes(16))
nonce = token_bytes(12)
sealed = cipher.encrypt(nonce, b"hello", aad=b"record-1")
assert cipher.decrypt(nonce, sealed, aad=b"record-1") == b"hello"
```

保存或传输 nonce、密文（含认证标签）和对应的附加数据。认证失败会抛出 `InvalidTag`。更多用法见 [0.3.0 新接口](https://github.com/j-z10/pygmssl/blob/main/docs/api.md#030-新接口)。

## SM2 + SM4-GCM envelopes · 数字信封与文件加密

Version 0.4.0 adds SM2 ciphertext conversion (DER, C1C3C2 and C1C2C3), Java interoperability tests with Bouncy Castle and Hutool, and authenticated file encryption.

以下接口要求 0.4.0 或更高版本。若 PyPI 版本较旧，可从新版仓库根目录运行 `python -m pip install .`。

```python
from pygmssl import SM2, seal, unseal

recipient = SM2.generate_new_pair()
public = SM2(pub_key=recipient.pub_key)
sealed = seal(public, b"hello" * 1000, aad=b"order-42")
assert unseal(recipient, sealed, aad=b"order-42") == b"hello" * 1000
```

大文件使用 `encrypt_file` 和 `decrypt_file`。信封采用 pygmssl 自定义格式，不能代替发送方签名。查看 [Java 对接与文件示例](https://github.com/j-z10/pygmssl/blob/main/docs/api.md#040-新接口) 和 [信封规范](https://github.com/j-z10/pygmssl/blob/main/docs/envelope.md)。

## More examples · 更多示例

| Task | Python API |
| --- | --- |
| [SM2 with Java · 跨语言验签](https://github.com/j-z10/pygmssl/blob/main/docs/api.md#sm2-签名与-java-验签) | `SM2.sign`, `SM2.verify` |
| [PEM keys · 密钥导入导出](https://github.com/j-z10/pygmssl/blob/main/docs/api.md#加密私钥-pem-与公钥-pem) | `SM2.import_public_key_from_pem` |
| [HMAC-SM3 · 消息认证](https://github.com/j-z10/pygmssl/blob/main/docs/api.md#hmac-sm3) | `pygmssl.sm3.SM3HMAC` |
| [SM4-CBC · 加解密](https://github.com/j-z10/pygmssl/blob/main/docs/api.md#sm4-cbc) | `SM4.encrypt`, `SM4.decrypt` |

## Project structure · 项目结构

| 目录 | 内容 |
| --- | --- |
| [src/pygmssl](https://github.com/j-z10/pygmssl/tree/main/src/pygmssl) | Python API 和参数检查 |
| [native](https://github.com/j-z10/pygmssl/tree/main/native) | CPython C 扩展，编译时静态链接 GmSSL |
| [tests](https://github.com/j-z10/pygmssl/tree/main/tests) | 单元测试、文档示例、Java 互操作和旧版兼容性测试 |

Python 绑定使用 [MIT 许可](https://github.com/j-z10/pygmssl/blob/main/LICENSE)。wheel 包含 GmSSL 的 Apache 2.0 许可文件 `pygmssl/LICENSE.GmSSL`。
