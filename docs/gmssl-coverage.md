# pygmssl 与 GmSSL v3.2.0 功能对照

基准为 pygmssl 0.2.0 静态链接的 [GmSSL v3.2.0](https://github.com/guanzhi/GmSSL/tree/v3.2.0)，
按[默认构建配置](https://github.com/guanzhi/GmSSL/blob/v3.2.0/CMakeLists.txt)
和[公开头文件](https://github.com/guanzhi/GmSSL/tree/v3.2.0/include/gmssl)
对照 Python 用户可以直接调用的功能。表中列举代表性接口，未逐一统计底层函数。
内部使用的编码和派生步骤不算独立 Python API。上游支持的功能不一定会链接进 wheel。调用示例见 [API 文档](api.md)。

## 已有封装和缺口

| 模块 | Python 已支持 | 尚未公开的能力和上游入口 |
| --- | --- | --- |
| SM2 密钥 | 生成、原始公私钥、从私钥推导公钥、公钥和加密私钥 PEM | 直接读写 DER（sm2_public_key_info_from_der 等）、密钥协商所需的 ECDH 运算（sm2_ecdh） |
| SM2 消息 | ZA、签名验签、自定义 ID、DER 和 64 字节签名、短消息加解密 | 分次签名验签（sm2_sign_update、sm2_verify_update）、独立密文编解码（sm2_ciphertext_from_der） |
| SM3 | 摘要、分次 update、SM3HMAC、带 ZA 的摘要 | SM3 KDF（sm3_kdf_init）、独立 HKDF 和 PBKDF2（hkdf_extract、sm3_pbkdf2） |
| SM4 | 带填充的 CBC 加解密 | GCM 认证加密（sm4_gcm_encrypt/decrypt）、CTR（sm4_ctr_encrypt）、CCM、XTS、OFB、CFB、ECB、CBC-MAC、无填充 CBC 和流式处理 |
| 版本 | 版本字符串和数值 | 不检测具体构建启用了哪些可选模块 |

## 尚未封装的模块

| 方向 | 上游入口示例 | 典型用途 |
| --- | --- | --- |
| 随机数 | rand_bytes | 生成随机字节 |
| 证书与签名容器 | x509_cert_from_der、x509_req_from_der、x509_crl_from_der、cms_sign | 证书、签名请求、吊销列表、CMS 消息 |
| SM9、ZUC | sm9_sign_init、sm9_encrypt、zuc_init | 标识密码和移动通信 |
| TLS、TLCP | tls12_do_connect、tls13_do_connect、tlcp_do_connect、tls_send、tls_recv | 安全连接和数据收发 |
| 硬件接口 | sdf_open_device、skf_load_library | 接入密码设备，实际使用还需要厂商驱动和设备 |
| 其他通用算法 | aes_encrypt、sha256_init、chacha20_init | 与非国密系统互操作 |

## 建议的实现顺序

1. 新增独立的 SM4-GCM API，明确 nonce、AAD、密文与认证标签的传递方式。
   使用上游测试向量，验证标签或 AAD 不匹配时不返回明文。保留原 CBC 接口。
2. 为已有 SM2 验签流程提供证书和 DER 输入。先支持从证书提取公钥，
   用同一证书做 Java 互操作测试。提取公钥本身不能证明证书可信，证书链验证需要单独设计。
3. 按实际协议分别封装 SM3 KDF、HKDF 和 PBKDF2，使用各自测试向量验证，
   避免把三者当成可互换的接口。再根据需求补 CTR 和流式处理。
4. SM9、ZUC、TLS/TLCP 和硬件模块单独评估，优先选择能持续运行互操作测试的场景。
