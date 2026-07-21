# OpenSSL 1.1.1m SM4 EVP 测试

本工程只调用 OpenSSL 1.1.1 已提供的公开 EVP 接口。只要汇编实现已经接入
libcrypto 的 SM4 后端，同一套测试就会经过该后端。

sm4_vector_test 覆盖 GB/T 32907 单块向量、解密回环和 100 万次迭代向量。
sm4_encrypt_decrypt_test 覆盖 ECB/CBC/CTR/CFB/OFB，分块 Update、原地加解密、
边界长度、PKCS#7 填充和无填充路径。sm4_perf 分别测量加密和解密吞吐。

标准向量：

    key        = 0123456789abcdeffedcba9876543210
    plaintext  = 0123456789abcdeffedcba9876543210
    ciphertext = 681edf34d206965e86b3e94f536e4246
    1,000,000  = 595298c7c6fd271f0402f804c33d3f66

## 构建

建议显式指定 OpenSSL 1.1.1m 安装目录：

    make clean
    make OPENSSL_DIR=/opt/openssl-1.1.1m

库在 lib64 时增加 OPENSSL_LIBDIR=/opt/openssl-1.1.1m/lib64。
不指定时使用 pkg-config libcrypto。

    make test
    ldd build/sm4_vector_test | grep libcrypto

## 性能

默认五种模式各测 1 秒、每次 EVP Update 处理 16 KiB：

    ./build/sm4_perf
    ./build/sm4_perf --cipher sm4-ecb --size 16384 --seconds 5
    ./build/sm4_perf --cipher sm4-ctr --size 16384 --iterations 100000
    ./build/sm4_perf --cipher all --seconds 3 --csv

ECB/CBC 的 size 必须是 16 的倍数；性能路径关闭填充。保密分支若注册了额外的
SM4 cipher（例如自定义 XTS），可直接用 --cipher <注册名称> 测性能。
XTS 不是 OpenSSL 1.1.1m 标准注册的 SM4 EVP 模式，正确性测试还需要该模式的
cipher 名称、双密钥布局和 tweak 约定。正式对比时应固定 CPU、编译选项和数据块大小。
