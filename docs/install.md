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

## 使用预编译 wheel

使用标准带 GIL 的 CPython 3.11–3.14。文件名中的 cp311-abi3 表示最低 CPython 版本和稳定 ABI，3.12、3.13、3.14 也能使用对应平台的同一份 wheel。

1. 登录 GitHub，在[原生构建记录](https://github.com/j-z10/pygmssl/actions/runs/53089939154)底部的 Artifacts 选择一个 ZIP。
2. 解压，将其中的 .whl 文件放到当前目录的 wheelhouse 文件夹。以下命令在 Windows 和 Unix 都无需展开通配符。

| Python 运行平台 | 下载的 Artifact |
| --- | --- |
| macOS Apple Silicon / arm64 | wheels-macos-latest |
| macOS Intel / x86_64 | wheels-macos-15-intel |
| Linux glibc / x86_64 | wheels-ubuntu-latest |
| Linux glibc / aarch64 | wheels-ubuntu-24.04-arm |
| Windows x64 / AMD64 | wheels-windows-latest |

```bash
python -m pip install --only-binary=:all: --find-links ./wheelhouse pygmssl==0.2.0
```

pip 会同时解析 pycryptodomex 依赖。CI 产物有保留期限，过期或无法下载时可使用下方源码路径。
[PyPI](https://pypi.org/project/pygmssl/#history) 列出 0.2.0 且提供对应平台的 wheel 后，直接执行 `python -m pip install --only-binary=:all: pygmssl==0.2.0` 即可。

## 从固定源码构建

需要 C 编译器、Python 开发头文件和网络。macOS 可用 Xcode Command Line Tools，Windows 可用 Visual Studio Build Tools 的 C++ 桌面开发工具，Linux 可用 GCC 和匹配解释器的开发包。构建后端会准备 CMake 3.26+，下载并校验 GmSSL 3.2.0 的 SHA-256。

```bash
python -m pip install "https://github.com/j-z10/pygmssl/archive/0deefeefc565fb11316bb7b82de590a0ebf95485.tar.gz"
```

## 确认安装结果

```bash
python -c "import pygmssl as gm; print(gm.__version__, gm.get_gmssl_version_str(), gm.__file__)"
```

输出应以 `0.2.0 GmSSL 3.2.0` 开头。接下来运行 [README 的签名示例](../README.md)。

- 仍是 0.1.2 或提示找不到系统 GmSSL 时，先执行 `python -m pip show pygmssl`，核对版本和安装路径。在 Notebook 中切换到对应环境并重启内核。
- 出现 `No matching distribution` 时，确认 ZIP 已解压，目标文件夹直接包含 .whl，再用 `python -m pip debug --verbose` 核对受支持的平台标签。Alpine Linux、PyPy 和自由线程版 Python 未列入本次 wheel 测试范围。
- 找不到 `pygmssl._native` 时，检查是否直接把仓库 src 目录加入了 PYTHONPATH。源码需要先构建安装。

## 从 0.1.x 迁移

不需要删除旧的系统库。0.2.0 加载包内扩展，更新系统 GmSSL 不会更新扩展里的版本。升级底层库时需安装重新构建的 wheel。

- 保留 SM2、SM3、SM3HMAC 和 SM4 调用方式。SM2 可从私钥推导公钥，传入不匹配的密钥会报错。
- 导入公钥时会验证公钥，PEM 密码不允许包含 NUL 字节。建议升级前用已有样本做签名、验签和解密回归。
- SM3 和 HMAC-SM3 的 digest() 读取当前快照，之后仍可继续 update()。
