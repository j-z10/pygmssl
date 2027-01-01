# pygmssl

[![CI](https://github.com/j-z10/pygmssl/actions/workflows/unittest.yml/badge.svg?branch=main)](https://github.com/j-z10/pygmssl/actions/workflows/unittest.yml)
[![Coverage](https://codecov.io/gh/j-z10/pygmssl/branch/main/graph/badge.svg)](https://app.codecov.io/gh/j-z10/pygmssl)
[![PyPI](https://img.shields.io/pypi/v/pygmssl.svg)](https://pypi.org/project/pygmssl/)
[![Downloads](https://img.shields.io/pypi/dm/pygmssl.svg)](https://pypi.org/project/pygmssl/#files)

Python 国密工具包，支持 SM2 签名验签与短消息加解密、SM3 摘要、HMAC-SM3 和 SM4-CBC。
从 0.2.0 起，预编译 wheel 内置 [GmSSL 3.2.0](https://github.com/guanzhi/GmSSL/releases/tag/v3.2.0)，无需手动安装 GmSSL 或配置动态库路径。

[安装与升级](https://github.com/j-z10/pygmssl/blob/main/docs/install.md) · [API 与示例](https://github.com/j-z10/pygmssl/blob/main/docs/api.md) · [功能对照](https://github.com/j-z10/pygmssl/blob/main/docs/gmssl-coverage.md) · [构建、测试与发布](https://github.com/j-z10/pygmssl/blob/main/docs/development.md)

## 安装

使用标准 CPython 3.11–3.14，在虚拟环境中运行：

```bash
python -m pip install -U pygmssl
python -c "import pygmssl as gm; print(gm.__version__, gm.get_gmssl_version_str())"
```

输出依次为 Python 包版本和内置 GmSSL 版本。0.2.0 使用 pycryptodomex 转换签名格式，0.2.1 源码已改用内置 GmSSL。
Linux 和 macOS 提供 x86_64、ARM64 安装包，Windows 提供 x64 安装包。
只想使用预编译包时，加上 `--only-binary=:all:`。其他环境见[源码安装](https://github.com/j-z10/pygmssl/blob/main/docs/install.md)。

## 签名与验签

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

## 项目结构

| 目录 | 内容 |
| --- | --- |
| [src/pygmssl](https://github.com/j-z10/pygmssl/tree/main/src/pygmssl) | Python API 和参数检查 |
| [native](https://github.com/j-z10/pygmssl/tree/main/native) | CPython C 扩展，编译时静态链接 GmSSL |
| [tests](https://github.com/j-z10/pygmssl/tree/main/tests) | 单元测试、文档示例、Java 互操作和旧版兼容性测试 |

Python 绑定使用 [MIT 许可](https://github.com/j-z10/pygmssl/blob/main/LICENSE)。wheel 包含 GmSSL 的 Apache 2.0 许可文件 `pygmssl/LICENSE.GmSSL`。
