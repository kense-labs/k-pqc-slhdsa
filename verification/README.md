# 有限域契约验证

- 实现提交 `e3f593d5e6a419a449f10062631c199e61bb625b`，工具 `k v0.8.5 (runtime 05df1a2ae2ee)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为FIPS 205 SLH-DSA (SPHINCS+) 无状态哈希签名：Winternitz WOTS+ 哈希链（含校验和）与 Merkle/FORS 认证路径根重建验证。
- [独立判据及枚举](model.k) 生成 80 个观察值，期望为真的有 12 个，为假的有 68 个。
- 输入边界为参数集 (0=非法/1=128s/2=192s/3=256s/4=非法) x 叶索引 (0..3) x 篡改模式 (0=正常/1=消息/2=WOTS链/3=认证路径) 共 80 组状态。
- 契约文件 SHA-256 为 `cb7e3b472ee30f80c294a595197595ff6ba6ef52c96d19be8b38d6cb79f1909c`。

## 结果

```text
states: 159 generated, 80 distinct, 0 left on queue, depth 2
actions (times enabled): Done=79 Evaluate=79
VERDICT: PASS
states: 161 generated, 81 distinct, 0 left on queue, depth 2
actions (times enabled): Done=80 Evaluate=80
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if computed_root != pk_root {` 改为 `    if computed_root == pk_root {` 后，第 16 号观察值出现反例。预期 1，实际 0，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
