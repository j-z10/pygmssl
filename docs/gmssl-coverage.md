# pygmssl 与 GmSSL v3.2.0 功能对照

基准为 pygmssl 0.4.0 静态链接的 [GmSSL v3.2.0](https://github.com/guanzhi/GmSSL/tree/v3.2.0)，
按[默认构建配置](https://github.com/guanzhi/GmSSL/blob/v3.2.0/CMakeLists.txt)
和[公开头文件](https://github.com/guanzhi/GmSSL/tree/v3.2.0/include/gmssl)
对照 Python 用户可以直接调用的功能。表中列举代表性接口，未逐一统计底层函数。
内部使用的编码和派生步骤不算独立 Python API。上游支持的功能不一定会链接进 wheel。调用示例见 [API 文档](api.md)。

## 已有封装和缺口

| 模块 | Python 已支持 | 尚未公开的能力和上游入口 |
| --- | --- | --- |
| SM2 密钥 | 生成、原始密钥、公钥推导、PEM、公私钥 DER、ECDH | 完整的身份认证密钥交换协议 |
| SM2 消息 | ZA、单次和分块签名验签、自定义 ID、DER 和 64 字节签名、短消息加解密、DER / C1C3C2 / C1C2C3 互转 | 多接收方 CMS 数字信封 |
| SM3 | 摘要、分次 update、SM3HMAC、带 ZA 的摘要、KDF、HKDF、PBKDF2 | 通用摘要算法选择 |
| SM4 | CBC 自动填充、GCM、CCM、CTR 单次和分块、CFB128、OFB、XTS | ECB、CBC-MAC、无填充 CBC、其他模式的分块接口 |
| X.509 | 解析单张 SM2 证书的 PEM / DER、提取公钥和基本字段 | 证书链验证、吊销检查、扩展字段解析 |
| 版本 | 版本字符串和数值 | 不检测具体构建启用了哪些可选模块 |

0.4.0 另提供基于 SM2 和 SM4-GCM 的[单接收方信封和文件加密](envelope.md)，采用 pygmssl 自定义格式。

## 尚未封装的模块

| 方向 | 上游入口示例 | 典型用途 |
| --- | --- | --- |
| 随机数 | rand_bytes | 生成随机字节 |
| 证书与签名容器 | x509_req_from_der、x509_crl_from_der、cms_sign | 签名请求、吊销列表、CMS 消息 |
| SM9、ZUC | sm9_sign_init、sm9_encrypt、zuc_init | 标识密码和移动通信 |
| TLS、TLCP | tls12_do_connect、tls13_do_connect、tlcp_do_connect、tls_send、tls_recv | 安全连接和数据收发 |
| 硬件接口 | sdf_open_device、skf_load_library | 接入密码设备，实际使用还需要厂商驱动和设备 |
| 其他通用算法 | aes_encrypt、sha256_init、chacha20_init | 与非国密系统互操作 |
