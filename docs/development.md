# 构建、测试与发布

## 从源码到 wheel

`from . import _native` 加载的是构建生成的 CPython 扩展。仓库内只维护 Python 和 C 绑定。构建流程如下：

1. pip 读取 [pyproject.toml](../pyproject.toml)，通过 scikit-build-core 调用 CMake。需要 C 编译器、Python 开发头文件和网络。
2. [CMakeLists.txt](../CMakeLists.txt) 从 GitHub 下载官方 GmSSL v3.2.0 归档，检查 SHA-256，解压到构建目录并编译静态库。
3. [module.c](../native/module.c) 注册模块并实现摘要接口。[sm2.c](../native/sm2.c) 和 [sm4.c](../native/sm4.c) 调用上游 API。链接后生成 _native.abi3.so 或 Windows 的 _native.pyd。
4. wheel 将扩展和上游许可证放进 pygmssl 目录。安装 wheel 时不用访问 GmSSL 源码仓库。升级上游需要同步更新下载地址、校验值、版本断言和文档，并重新构建。

## 依赖范围

- 从 0.2.1 起，默认安装没有第三方 Python 运行时依赖。SM2 的 DER 与 64 字节签名转换使用静态链接的 GmSSL。0.2.0 仍依赖 pycryptodomex。
- 构建由 scikit-build-core 管理，按需准备 CMake 和 Ninja。预编译 wheel 用户无需安装这些工具。
- test 额外依赖包含 pytest 和 pytest-cov，lint 包含 flake8。gcovr 只用于原生覆盖率，Java 环境只用于互操作测试。

## 本地开发

在仓库根目录激活[虚拟环境](install.md)，运行：

```bash
python -m pip install ".[test,lint]"
python -m flake8 src tests scripts
python -m pytest -q
python -c "from pygmssl import _native; print(_native.__file__)"
```

改动源码后重新安装再测试。不要仅将 src 加到 PYTHONPATH，目录中没有编译好的扩展。测试会逐段执行 README 和 [API 文档](api.md) 的 Python 示例。未配置 SM2_JAVA_CP 时自动跳过 Java 测试。Linux CI 编译 [Java 验签示例](../tests/java/VerifySM2.java)，并运行 [SM2 双向加解密](../tests/java/CipherSM2.java)。测试使用校验过的 Bouncy Castle 1.83 和 Hutool 5.8.42。用 JDK 17 或以上版本编译两个类，将输出目录和两个 JAR 一起加入 SM2_JAVA_CP。依赖下载和校验命令见 [CI](../.github/workflows/unittest.yml)。

## 覆盖率

[测试工作流](../.github/workflows/unittest.yml) 在 Linux 测试 CPython 3.11–3.14，同时在 Windows 和 macOS 测试 3.12。保留的 v3.1.1 检查名称对应旧版签名样本，运行时检查内置版本为 3.2.0。

| 范围 | 检查指标 | 最低值 |
| --- | --- | --- |
| src/pygmssl | coverage.py 语句和分支的合并覆盖率 | 98% |
| native/*.c | gcovr 行覆盖率 | 95% |
| native/*.c | gcovr 分支覆盖率 | 65% |

以下命令适用于 Linux + GCC。建议在干净的构建目录中采集，以免合并之前的执行计数。

```bash
python -m pip install gcovr==8.9
python -m pip install ".[test]" -Cbuild-dir=build/coverage -Ccmake.define.PYGMSSL_COVERAGE=ON
python -m pytest -q --cov=pygmssl --cov-branch --cov-fail-under=98 --cov-precision=2 --cov-report=term-missing --cov-report=xml:build/python.xml
gcovr --filter native/ --txt --xml build/native.xml --fail-under-line 95 --fail-under-branch 65 build/coverage
python scripts/report_coverage.py
```

macOS + Apple Clang 可给 gcovr 增加 `--gcov-executable 'xcrun llvm-cov gcov'`。
仅在覆盖率构建中对自有 C 扩展插桩。GmSSL 源码、测试代码和发布 wheel 均不插桩。
在 Actions 的 Linux 3.12 任务摘要中查看两层覆盖率，下载 results 工件查看 JUnit 和 XML 报告。Codecov 徽章汇总 main 分支的报告，统计方式与本地单项指标可能有差异。

## 发布检查

[打包工作流](../.github/workflows/python-publish.yml) 在 PR 和正式 Release 上运行。PR 不上传到 PyPI。

- cibuildwheel 在五个平台构建和安装测试，abi3audit 验证稳定 ABI。
- validate 检查源码包、五个平台的 wheel、内置许可、扩展、版本和元数据。Linux 3.14 先在新环境关闭包索引验证独立安装，再分别安装 abi3 wheel 和源码包运行测试。
- 发布前同步 pyproject.toml 与 src/pygmssl/__init__.py 版本。正式 Release 标签应为 v 加版本号。deploy 只下载并上传 validate 已检查的文件。
- 上传完成后在新虚拟环境中按[用户安装流程](install.md)核对版本和签名示例。

## PyPI Trusted Publishing

在 [PyPI 项目设置](https://pypi.org/manage/project/pygmssl/settings/publishing/) 中添加 GitHub Publisher。Owner 为 `j-z10`，Repository 为 `pygmssl`，Workflow 为 `python-publish.yml`，Environment 为 `pypi`。仓库、工作流文件名或环境改名时，应同步更新 PyPI 配置。

只有发布 `v` 开头的 Release 标签且 validate 通过后，deploy 才能通过 GitHub OIDC 获取短期发布凭据。该作业仅下载本次运行的 checked-dist，不检出或构建项目代码。PR 和构建作业均无签发 OIDC 身份令牌的权限。建议在 GitHub 环境设置中另外限制允许部署的标签。

首次切换后，检查正式发布的 deploy 日志及 PyPI 各文件的来源证明，核对工作流和提交，并在干净环境安装验证。确认成功后，在 PyPI 撤销原发布令牌并删除 GitHub 的旧 Secret。不要在排错时输出凭据。详见 [PyPI 官方配置](https://docs.pypi.org/trusted-publishers/using-a-publisher/)。
