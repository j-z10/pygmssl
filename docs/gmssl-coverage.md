# pygmssl 与 GmSSL v3.2.0 功能对照

基准为 pygmssl 0.2.x 静态链接的 [GmSSL v3.2.0](https://github.com/guanzhi/GmSSL/tree/v3.2.0)，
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

## 迁移建议

以下是候选功能，尚未作为 Python API 实现。按现有用户可以直接复用的场景排序。
0.2.1 的源码已用 sm2_signature_from_der / sm2_signature_to_der 接管签名格式转换，
后续封装也优先使用 GmSSL 上游接口，保持默认安装无第三方 Python 运行时依赖。

| 优先级 | 用户场景 | GmSSL 3.2.0 入口 | 验收重点 |
| --- | --- | --- | --- |
| 1 | SM4-GCM 认证加密 | [sm4_gcm_encrypt / decrypt](https://github.com/guanzhi/GmSSL/blob/v3.2.0/include/gmssl/sm4.h) | 分清 nonce、AAD、密文和标签，使用标准向量，认证失败不返回明文 |
| 1 | 对接只提供证书的 SM2 验签方 | x509_cert_get_subject_public_key、sm2_public_key_info_from_der | 从 PEM / DER 提取 SM2 公钥，拒绝错类型，与 Java 对同一消息交叉验签 |
| 2 | 按协议处理长消息 | sm4_ctr_encrypt_init / update / finish、sm2_sign_update、sm2_verify_update | 任意分块与一次处理结果一致，明确 CTR 不提供认证，避免计数器重复 |
| 2 | 协议约定的密钥派生 | sm3_kdf_init、sm3_pbkdf2、hkdf_extract、hkdf_expand | 按具体协议分别给出接口和已知答案测试，不混用三种派生方式 |
| 2 | SM2 互操作 | sm2_ciphertext_from_der / to_der、sm2_ecdh | 明确密文编码和双方输入，用外部实现交叉验证。ECDH 运算不等同于完整密钥交换协议 |
| 3 | 证书信任与消息容器 | x509_certs_verify、x509_cert_check_crl、cms_sign、cms_verify | 用本地测试 CA 验证信任链、到期、吊销和错误签名。提取公钥本身不能证明证书可信 |
| 按需 | SM9、ZUC、TLS/TLCP、硬件设备 | 见上表 | 有对应互操作方、设备和持续测试条件后再扩展 |

其中 SM4-GCM 与现有 CBC 的参数和返回值不同，建议保留 CBC 的现有行为，单独设计认证加密接口。
