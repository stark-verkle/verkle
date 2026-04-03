# STARK-style Verkle Tree — 架构总览

## 项目定位

本项目实现一种**完全基于哈希函数**的 Verkle Tree（向量承诺树），不依赖椭圆曲线、KZG 多项式承诺或任何具有量子脆弱性的密码学原语。其核心技术栈为：

```
BabyBear 有限域  →  Poseidon2 哈希  →  NTT/INTT
     ↓                    ↓               ↓
RS 编码（2048点） → FRI 低度性证明  → Verkle 路径证明
```

安全性完全依赖哈希碰撞困难性假设，在后量子时代与经典密码学时代均严格成立。

---

## 系统层次结构

```
┌────────────────────────────────────────────────────┐
│                  Verkle Tree                       │
│  Put / Get / Commit / GetProof / VerifyProof       │
│  (verkle/tree.go, node.go, proof.go)               │
├──────────────┬─────────────────────────────────────┤
│  向量承诺    │         FRI 低度性证明              │
│  (Merkle +   │  Prover → Fold → Commit → Query     │
│   Poseidon2) │  (fri/prover.go, folding.go)        │
├──────────────┴─────────────────────────────────────┤
│          Reed-Solomon 编码器                       │
│  width=256 符号  →  NTT  →  2048 点 codeword       │
│  (rs/encoder.go)                                   │
├────────────────────────────────────────────────────┤
│     Poseidon2 哈希  +  Merkle Tree                 │
│  (hash/poseidon2/, hash/merkle.go, hash/hash.go)   │
├────────────────────────────────────────────────────┤
│           BabyBear 有限域  +  NTT                  │
│  Element / Add / Mul / Inv / NTT / INTT            │
│  (field/babybear.go, element.go, fft.go)           │
└────────────────────────────────────────────────────┘
```

---

## 包职责一览

| 包路径 | 职责 |
|--------|------|
| `field/` | BabyBear 有限域算术、NTT/INTT、多项式工具 |
| `hash/poseidon2/` | Poseidon2 置换、哈希函数（域内 + 字节模式） |
| `hash/` | Hasher 接口、Merkle Tree、VectorCommitment |
| `rs/` | Reed-Solomon 编码（基于 NTT 的多项式求值） |
| `fri/` | FRI 协议：Transcript、折叠、Prover、Verifier |
| `verkle/` | Verkle Tree 节点、树、证明结构与验证 |
| `config.go` | 全局可调参数（Width、Rate、FRIRounds 等） |
| `types.go` | 跨包共享的核心类型定义 |
| `errors.go` | 统一错误变量 |
| `benchmark/` | 全系统性能基准测试 |
| `examples/` | 可运行的集成示例与测试 |

---

## 数据流：从写入到证明

### 1. 写入阶段（`Tree.Put`）

```
key []byte ──► 按字节拆分为路径 [b0, b1, b2, ...]
                       │
              沿路径逐层找/创建 Node
                       │
              在叶子节点存储 value [32]byte
              标记沿路所有节点 dirty = true
```

### 2. 提交阶段（`Tree.Commit`）

```
深度优先递归遍历所有 dirty 节点
       │
  叶子节点：
    value → Poseidon2.HashBytes → FieldDigest[8]
    FieldDigest 作为第 i 个槽位的域元素表示
       │
  内部节点（width=256 个孩子）：
    ① 收集 256 个子节点哈希 → FieldDigest[256]
    ② Poseidon2 Merkle Tree → VectorRoot（向量承诺）
    ③ 为 256 个域元素做 NTT 零填充至 2048
       → RS Codeword（长度 2048）
    ④ Poseidon2 Merkle Tree on codeword → CodewordRoot
```

提交后每个节点持有两个承诺根：
- `VectorRoot`：对原始 256 个子哈希的 Merkle Root
- `CodewordRoot`：对 RS 编码后 2048 个值的 Merkle Root

### 3. 证明阶段（`Tree.GetProof`）

```
key → 路径 [b0, b1, ..., b_{d-1}]
       │
  对路径上每一层节点执行：
    ① 在 VectorRoot 的 Merkle Tree 中获取第 b_i 槽的路径证明
    ② 用 FRI Prover 对该节点的 RS Codeword 生成低度性证明
       - FRI 折叠 11 轮（2048→1024→...→1）
       - 每轮 3 次随机查询 + Merkle 路径
    ③ 记录 (VectorRoot, CodewordRoot, MerklePath, FRIProof)
       │
  最终输出 VerkleProof（msgpack 序列化，约 400B 元数据 + FRI 证明体）
```

### 4. 验证阶段（`Tree.VerifyProof`）

```
VerkleProof
    │
  对路径上每一层节点：
    ① 验证 VectorRoot 中第 b_i 槽的 Merkle 路径
    ② 用 FRI Verifier 验证低度性证明：
       - 重放 Fiat-Shamir Transcript → 相同随机挑战序列
       - 检查每轮查询值与 Merkle 路径一致
       - 检查折叠关系（folding relation）成立
    ③ 检查相邻层的哈希传递关系
    │
  全部通过 → 证明有效
```

---

## 安全性分析

### 安全假设
- **唯一假设**：Poseidon2/SHA3 哈希函数的碰撞困难性
- 不依赖离散对数、椭圆曲线或格问题

### 参数默认安全级别

| 参数 | 默认值 | 安全贡献 |
|------|--------|----------|
| Width | 256 | 分支因子，影响树深 |
| Rate | 8 | 编码率，决定 FRI 抽样效率（Rate 越大 → 更少查询轮次） |
| FRIRounds | 11 | log₂(2048) = 11，完整折叠 |
| QueriesPerRound | 3 | 每轮 3 次 → 约 128-bit 安全 |
| Poseidon2 | t=16, RF=8, RP=22 | 抗碰撞 128-bit |

### 证明大小估算

| 组件 | 大小 |
|------|------|
| 单层 VectorRoot Merkle 路径 | ~256 B（log₂256=8 层 × 32B） |
| 单层 FRI 证明（11轮×3查询） | ~22 KB |
| 单层总计 | ~23 KB |
| 8 层路径总计 | ~185 KB |
| 16 层路径总计 | ~370 KB |

与 KZG（单层 48B，8层 384B）相比证明体积大 ~500 倍，但获得后量子安全性。

---

## 性能特征

| 操作 | 耗时（参考，单核 AMD Ryzen 7 5800X） |
|------|--------------------------------------|
| Commit（3个键，深度3） | ~1.9s |
| NTT（2048点） | ~50µs |
| Poseidon2 单次置换（t=16） | ~2µs |
| Merkle Tree（256叶子） | ~0.5ms |
| FRI Prove（11轮） | ~1.5s |

> 注：FRI Prove 是性能瓶颈，主要耗时在 NTT 和 Merkle Tree 构建。
> 可通过并行折叠（`NTTParallel`）优化。

---

## 主要局限与未来方向

1. **证明体积大**：与 KZG 相差 500 倍，不适合链上逐交易验证
2. **EVM 验证 Gas 极高**：需要 FRI 验证预编译（EIP-级别工作）
3. **性能有待优化**：
   - 尚未启用 AVX2 SIMD（留有 build tag 扩展点）
   - 批量证明（aggregate proof）未实现
4. **Goldilocks64 扩展**：留有域切换接口，可迁移到 Goldilocks（p=2⁶⁴-2³²+1）

---
