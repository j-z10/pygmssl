# pygmssl

Python 国密工具包，提供 SM2 签名验签和短消息加解密、SM3 摘要、HMAC-SM3 和 SM4-CBC。
0.2.0 将 [GmSSL 3.2.0](https://github.com/guanzhi/GmSSL/releases/tag/v3.2.0) 静态链接到原生扩展中。使用预编译 wheel 无需安装编译器或系统 GmSSL。

[安装与升级](https://github.com/j-z10/pygmssl/blob/main/docs/install.md) · [API 与示例](https://github.com/j-z10/pygmssl/blob/main/docs/api.md) · [功能对照](https://github.com/j-z10/pygmssl/blob/main/docs/gmssl-coverage.md)

## 安装 0.2.0

使用标准 CPython 3.11–3.14，建议在虚拟环境中安装。
请先查看 [PyPI 版本列表](https://pypi.org/project/pygmssl/#history)。如果最新版本仍为 0.1.2，直接安装会得到依赖系统 GmSSL 3.1.1 的旧版。

**预编译包**　登录 GitHub，按[平台表](https://github.com/j-z10/pygmssl/blob/main/docs/install.md)下载对应的 [CI 产物](https://github.com/j-z10/pygmssl/actions/runs/53089939154)，将 ZIP 中的 .whl 文件放到当前目录下的 wheelhouse 文件夹。执行以下命令，pip 会自动匹配平台。

```bash
python -m pip install --only-binary=:all: --find-links ./wheelhouse pygmssl==0.2.0
```

**从源码安装**　有 C 编译器和 Python 开发头文件时，可以直接使用以下命令安装已验证的提交。构建需要联网下载依赖和 GmSSL 源码。

```bash
python -m pip install "https://github.com/j-z10/pygmssl/archive/0deefeefc565fb11316bb7b82de590a0ebf95485.tar.gz"
```

## 第一次签名与验签

```python
import pygmssl
from pygmssl import SM2

print(pygmssl.__version__, pygmssl.get_gmssl_version_str())  # 0.2.0 GmSSL 3.2.0
message = "你好，国密".encode("utf-8")
signer = SM2.generate_new_pair()
signature = signer.sign(message)
verifier = SM2(pub_key=signer.pub_key)
assert verifier.verify(message, signature)
print("验签通过")
```

这个示例每次运行都生成新密钥。需要跨进程使用时，请参考 [PEM 保存与加载、Java 验签和其他算法](https://github.com/j-z10/pygmssl/blob/main/docs/api.md)。

## 开发与许可

在仓库根目录运行以下命令构建并测试。Linux CI 另行配置 Java 验签，详见 [测试工作流](https://github.com/j-z10/pygmssl/blob/main/.github/workflows/unittest.yml)。

```bash
python -m pip install ".[test]"
python -m pytest -q
```

Python 绑定使用 MIT 许可。wheel 内含 GmSSL 的 Apache 2.0 许可文件 pygmssl/LICENSE.GmSSL。
