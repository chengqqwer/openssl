# OpenSSL SM4 EVP 测试工程

本工程最终只生成两个可执行文件：build/sm4_correctness_test 和 build/sm4_perf。
正确性程序统一覆盖标准向量、ECB/CBC/CTR/CFB/OFB、SM4-GCM、两套 SM4-XTS，
以及分块 Update、原地操作、填充/无填充和错误 Tag 拒绝。

标准向量：

    key        = 0123456789abcdeffedcba9876543210
    plaintext  = 0123456789abcdeffedcba9876543210
    ciphertext = 681edf34d206965e86b3e94f536e4246
    1,000,000  = 595298c7c6fd271f0402f804c33d3f66

## 构建

可直接指定源码编译目录（不需要 make install），源码必须先执行 make：

    make clean
    make OPENSSL_DIR=/path/to/openssl-1.1.1m OPENSSL_LIBDIR=/path/to/openssl-1.1.1m

OpenSSL 3.x 源码目录同样适用；库在 lib64 时将 OPENSSL_LIBDIR 指向对应 lib64。
不指定时使用 pkg-config libcrypto。
OpenSSL 3.x 优先使用 EVP_CIPHER_fetch 获取算法，OpenSSL 1.1.1 使用兼容接口。

    make test
    ldd build/sm4_correctness_test | grep libcrypto

## 性能
性能输出按“算法外层、包长内层”分组：先完整输出 sm4-ecb 的所有包长，再输出 sm4-cbc 等后续算法。每个包长均包含 encrypt/decrypt 两行。
默认先完成全部算法的 Encryption phase，再完成全部算法的 Decryption phase。

默认一次测试包长 16、64、256、1024、4096、16384、65536 字节，并测试 ECB/CBC/CTR/CFB/OFB/GCM/XTS：

    ./build/sm4_perf
    ./build/sm4_perf --cipher sm4-ecb --size 16384 --seconds 5
    ./build/sm4_perf --cipher sm4-ctr --size 16384 --iterations 100000
    ./build/sm4_perf --cipher all --seconds 3 --csv

ECB/CBC/XTS 的 size 必须是 16 的倍数；性能路径关闭填充。保密分支若注册了额外的
SM4 cipher（例如自定义 XTS），可直接用 --cipher <注册名称> 测性能。
XTS 不是 OpenSSL 1.1.1m 标准注册的 SM4 EVP 模式，正确性测试还需要该模式的
cipher 名称、双密钥布局和 tweak 约定。正式对比时应固定 CPU、编译选项和数据块大小。
