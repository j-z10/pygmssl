# 安装与升级

## 选对解释器

建议先建立虚拟环境。下面的命令在项目目录中执行，Windows 如果只有 py 命令，可用 py -3.12 代替第一条命令中的 python。

```bash
python -m venv .venv
```

macOS / Linux 执行 `source .venv/bin/activate`，Windows PowerShell 执行 `.\.venv\Scripts\Activate.ps1`。
确认解释器、版本和架构，选择与 Python 进程匹配的包。

```bash
python -c "import platform,sys; print(sys.executable, platform.python_implementation(), platform.python_version(), platform.machine())"
```

## 从 PyPI 安装

```bash
python -m pip install --upgrade --only-binary=:all: pygmssl
```

需要复现 0.2.0 时，将包名换成 `pygmssl==0.2.0`。该版本使用 pycryptodomex 转换 SM2 签名格式。0.2.1 改用 GmSSL，默认安装不再引入第三方 Python 包。
文件名中的 cp311-abi3 表示最低 CPython 版本和稳定 ABI。标准带 GIL 的 CPython 3.11–3.14 在同一平台可以使用同一个 wheel。

## 手动下载与离线安装

从 [PyPI 文件列表](https://pypi.org/project/pygmssl/#files) 或 [0.2.0 的 GitHub Release](https://github.com/j-z10/pygmssl/releases/tag/v0.2.0) 下载匹配的 .whl。GitHub Release 同时提供 SHA256SUMS。

| 平台 | 文件名中的平台标签 |
| --- | --- |
| Apple Silicon Mac | macosx_11_0_arm64 |
| Intel Mac | macosx_11_0_x86_64 |
| Linux glibc x86_64 | manylinux…x86_64 |
| Linux glibc ARM64 | manylinux…aarch64 |
| Windows x64 | win_amd64 |

离线部署时，先在与目标机操作系统、架构和 Python 版本相同的联网环境中下载包和依赖。

```bash
python -m pip download --only-binary=:all: --dest wheelhouse pygmssl
```

将整个 wheelhouse 目录复制到目标机，执行：

```bash
python -m pip install --no-index --find-links ./wheelhouse pygmssl
```

## 从固定源码构建

需要 C 编译器、Python 开发头文件和网络。macOS 可用 Xcode Command Line Tools，Windows 可用 Visual Studio Build Tools 的 C++ 桌面开发工具，Linux 可用 GCC 和匹配解释器的开发包。构建后端会准备 CMake 3.26+，下载并校验 GmSSL 3.2.0 的 SHA-256。

```bash
python -m pip install "https://github.com/j-z10/pygmssl/archive/refs/tags/v0.2.0.tar.gz"
```

## 确认安装结果

```bash
python -c "import pygmssl as gm; print(gm.__version__, gm.get_gmssl_version_str(), gm.__file__)"
```

输出显示包版本、GmSSL 版本和模块路径，例如 `0.2.0 GmSSL 3.2.0`。接下来运行 [README 的签名示例](../README.md#sm2-signing-and-verification--签名与验签)。

- 仍是 0.1.2 或提示找不到系统 GmSSL 时，先执行 `python -m pip show pygmssl`，核对版本和安装路径。在 Notebook 中切换到对应环境并重启内核。
- 出现 `No matching distribution` 时，使用离线包时确认目标文件夹直接包含 .whl，再用 `python -m pip debug --verbose` 核对受支持的平台标签。Alpine Linux、PyPy 和自由线程版 Python 未列入本次 wheel 测试范围。
- 找不到 `pygmssl._native` 时，检查是否直接把仓库 src 目录加入了 PYTHONPATH。源码需要先构建安装。

## 从 0.1.x 迁移

不需要删除旧的系统库。0.2.0 加载包内扩展，更新系统 GmSSL 不会更新扩展里的版本。升级底层库时需安装重新构建的 wheel。

- 保留 SM2、SM3、SM3HMAC 和 SM4 调用方式。SM2 可从私钥推导公钥，传入不匹配的密钥会报错。
- 导入公钥时会验证公钥，PEM 密码不允许包含 NUL 字节。建议升级前用已有样本做签名、验签和解密回归。
- SM3 和 HMAC-SM3 的 digest() 读取当前快照，之后仍可继续 update()。
