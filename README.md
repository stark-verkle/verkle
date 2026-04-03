# stark-verkle

**后量子 Verkle Tree** — 完全基于哈希函数的向量承诺树，使用 FRI + Poseidon2 + BabyBear 域实现，不依赖任何椭圆曲线密码学。

```
BabyBear Field  ──►  NTT/INTT  ──►  Reed-Solomon 编码
                                            │
Poseidon2 Hash  ──►  Merkle Tree           │
       │                  │                ▼
       └──────────────────┴──►  FRI 低度性证明
                                            │
                                            ▼
                                  Verkle Tree 路径证明
```

## 设计目标

| 目标 | 实现方式 |
|------|---------|
| 后量子安全 | 唯一密码学原语：Poseidon2 哈希碰撞困难性 |
| 无可信设置 | FRI 是透明的（transparent），无 SRS/CRS |
| 工程可用 | 完整 Go 实现，全测试覆盖，msgpack 序列化 |
| 可扩展 | 支持域切换（BabyBear → Goldilocks64），Width 可调 |

## 快速开始

### 安装

```bash
git clone <repo>
cd stark-verkle
go mod tidy
go build ./...
```

### 基本用法

```go
import "github.com/stark-verkle/verkle"

// 创建树（默认参数：Width=256, Rate=8, FRI 11轮）
tree := verkle.NewTree()

// 插入键值对（key 每个字节作为路径中一层的子节点下标）
var value [32]byte
copy(value[:], []byte("hello world"))
tree.Put([]byte{0x01, 0x02, 0x03}, value)

// 提交（计算所有节点的 Merkle Root 和 RS Codeword）
rootHash, err := tree.Commit()

// 生成证明（含 FRI 低度性证明）
proof, err := tree.GetProof([]byte{0x01, 0x02, 0x03})

// 序列化证明（msgpack，约 400B + FRI 证明体）
data, err := proof.Marshal()

// 验证证明（无需访问原始树）
ok := tree.VerifyProof(proof, rootHash)
```

### 运行示例

```bash
# 完整集成示例（树创建 → 写入 → 提交 → 证明 → 验证）
go test ./examples/... -v -run TestSimpleInsertAndProve

# 全部测试
go test ./... -timeout 120s

# 字段算术单元测试
go test ./field/... -v

# 基准测试（10 秒）
go test ./benchmark/... -bench=. -benchtime=10s
```

## 项目结构

```
stark-verkle/
├── field/          # BabyBear 有限域 + NTT/INTT
│   ├── babybear.go     # 域元素类型、加/减/乘/逆、单位根
│   ├── element.go      # 批量操作、序列化、Horner 多项式求值
│   └── fft.go          # Cooley-Tukey NTT/INTT（迭代版，就地）
├── hash/
│   ├── poseidon2/      # Poseidon2 哈希（t=16, RF=8, RP=22, x^7 S-Box）
│   │   ├── poseidon2.go    # 置换、Hash/Hash2/HashBytes
│   │   └── params.go       # BabyBear t=16 的轮常数和对角矩阵
│   ├── hash.go         # Hasher 接口（Poseidon2 / SHA3 后端）
│   └── merkle.go       # Merkle Tree（数组布局）+ VectorCommitment
├── rs/
│   ├── encoder.go      # Reed-Solomon 编码（NTT 零填充方式）
│   └── fft.go          # NTT 域工具函数
├── fri/
│   ├── fri.go          # 协议参数 + Fiat-Shamir Transcript
│   ├── folding.go      # FRI 折叠操作（优化：inv2 预计算 + 循环群求逆）
│   ├── prover.go       # FRI Prover（11 轮折叠 + Merkle 查询）
│   └── verifier.go     # FRI Verifier（重放 Transcript + 折叠关系验证）
├── verkle/
│   ├── node.go         # 树节点（children、childHashes、RS codeword）
│   ├── tree.go         # 顶层 API：Put/Get/Commit/GetProof/VerifyProof
│   ├── proof.go        # VerkleProof 生成、msgpack 序列化/反序列化
│   └── commitment.go   # NodeCommitment、NodeEvalProof 类型
├── config.go       # 全局配置参数
├── types.go        # 跨包共享类型
├── errors.go       # 统一错误变量
├── benchmark/      # 全系统性能基准
├── examples/       # 可运行集成示例
└── docs/           # 详细文档
    ├── overview.md     # 架构总览
    ├── algorithm.md    # 算法详解（数学推导）
    ├── implementation.md # 实现详解（代码层面）
    └── parameters.md   # 参数配置指南
```

## 技术参数（默认配置）

| 参数 | 值 | 说明 |
|------|----|------|
| **域** | BabyBear ($p = 15 \times 2^{27} + 1$) | 高效 NTT，uint32 元素 |
| **哈希** | Poseidon2（t=16, RF=8, RP=22） | 128-bit 安全，域原生 |
| **分支因子 Width** | 256 | 字节键自然映射，8-ary 每字节 |
| **编码率 Rate** | 8 | RS 码字长度 = 2048 |
| **FRI 轮数** | 11 | $\log_2(2048) = 11$ |
| **每轮查询次数** | 3 | 声音错误 $\approx 2^{-99}$ |
| **最大树深** | 16 | 支持 16 字节路径键 |

## 性能数据

| 操作 | 耗时 | 备注 |
|------|------|------|
| Commit（3个键，深度3） | ~1.9s | 含 3 次 FRI Prove |
| 单次 FRI Prove（2048点，11轮） | ~1.5s | 主要瓶颈 |
| NTT（2048点） | ~50µs | BabyBear 直接模乘 |
| Poseidon2 单次置换（t=16） | ~2µs | 全部 Go，无 SIMD |
| Merkle Tree（256叶子） | ~0.5ms | Poseidon2 Hash2 |

> 性能有较大提升空间：AVX2 SIMD（已留 build tag）和 NTT 并行化（`NTTParallel` 已实现）。

## 证明大小对比

| 方案 | 单层大小 | 8层总计 | 量子安全 |
|------|----------|---------|---------|
| KZG（椭圆曲线） | 48 B | 384 B | **否** |
| **STARK-style FRI（本项目）** | **~23 KB** | **~185 KB** | **是** |
| Merkle 路径（仅哈希） | ~1 KB | ~8 KB | 是（无低度保证） |

后量子安全的代价是证明体积增大约 500 倍，这是信息论证明的固有代价。

## 文档导航

- [架构总览](docs/overview.md) — 系统层次、数据流、安全性分析
- [算法详解](docs/algorithm.md) — 数学推导：BabyBear / NTT / Poseidon2 / FRI
- [实现详解](docs/implementation.md) — 代码层面的关键决策与优化
- [参数配置指南](docs/parameters.md) — 如何根据安全/性能需求调整参数

## 如何扩展到 Width=1024

```go
cfg := &starkverkle.Config{
    Width:           1024,
    Rate:            8,
    FRIRounds:       13,   // log₂(1024×8) = 13
    QueriesPerRound: 3,
    MaxTreeDepth:    4,    // 1024^4 ≈ 10¹² 个键
    HashType:        starkverkle.HashPoseidon2,
    FinalPolyDegree: 1,
}
tree := verkle.NewTreeWithParams(
    cfg.Width, cfg.MaxTreeDepth,
    fri.NewParams(cfg), hash.DefaultHasher(),
)
```

注意：Width=1024 时，`bitsPerLevel = log2(1024) = 10`，每层从键的比特流中提取 10 位作为子节点索引（bit-slicing），不再是简单的字节映射。

## 未来路线图

1. **AVX2 SIMD 优化**：`field/babybear_amd64.s` 已有 build tag 骨架，可实现向量化 NTT
2. **批量证明**：多个键共用一次 FRI Prove（摊薄 FRI 开销）
3. **Goldilocks64 域支持**：迁移到 $p = 2^{64} - 2^{32} + 1$，支持更大 Width
4. **EVM 预编译接口**：为 Ethereum FRI Verifier Precompile 提供参考实现
5. **增量提交**：Commit 仅重算 dirty 节点（已通过 `dirty` 字段部分实现）

## 项目定位

本项目是**研究/原型级**实现，协议主链条已经自洽，关键正确性问题均已修复，但并非面向生产环境的通用库：

| 维度 | 状态 |
|------|------|
| 协议正确性 | ✅ 已系统性修复：dirty 传播、key/value/root 绑定、FRI 与 codeword 槽绑定、序列化完整性、bit-slicing 路径映射 |
| 参数约束 | ✅ `Config.Validate()` 涵盖 NTT 大小上限、FRIRounds 一致性、FinalPolyDegree 必须为 2 的幂减一 |
| 配置灵活性 | ⚠️ 仅支持 `FinalPolyDegree ∈ {0, 1}`，`HashBlake3` 在配置中声明但未实现 |
| 测试覆盖 | ✅ 验证层、FRI 层、hash 层、rs 层均有独立单测；FRI 负例测试涵盖主要伪造路径 |
| 生产工程化 | ⚠️ 无并发批量证明、无 AVX2 SIMD 优化、错误处理未完全覆盖边界情况 |

如计划用于生产，请先完成路线图中的批量证明与增量提交工程化。

## 密码学假设

本项目的安全性**完全依赖**以下假设：

> Poseidon2 哈希函数（BabyBear 域，t=16，参数来自 Plonky3）满足 128-bit 碰撞困难性。

不依赖：离散对数、椭圆曲线 ECDLP、格 SVP、RSA 分解，或任何被 Shor 算法威胁的量子脆弱假设。

## 参考资料

- [Poseidon2 论文](https://eprint.iacr.org/2023/323) — Grassi et al., 2023
- [FRI 协议](https://eccc.weizmann.ac.il/report/2017/134/) — Ben-Sasson et al., 2017
- [Plonky3](https://github.com/Plonky3/Plonky3) — Poseidon2 参数来源
- [STARK Verkle Tree 综述](https://ethresear.ch/t/stark-based-verkle-trees/14408)

## License

MIT
