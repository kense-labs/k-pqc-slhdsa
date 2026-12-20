# k-pqc-slhdsa

K2003 · 无状态哈希签名 · **v0.1.1** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

FIPS 205 SLH-DSA (SPHINCS+) 无状态哈希签名：Winternitz WOTS+ 哈希链（含校验和）与 Merkle/FORS 认证路径根重建验证。

## 架构与安装

根门面 [`pqc_slhdsa.k`](pqc_slhdsa.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import pqc_slhdsa;`：

```sh
k add kense-labs/k-pqc-slhdsa --version "^0.1.1"
k lock
k audit
```

## 本地验证与版本演进

[实现](pqc_slhdsa.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：参数集 (0=非法/1=128s/2=192s/3=256s/4=非法) x 叶索引 (0..3) x 篡改模式 (0=正常/1=消息/2=WOTS链/3=认证路径) 共 80 组状态。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
