# 参数配置指南

本文系统说明 STARK-style Verkle Tree 各可调参数的含义、取值范围、权衡关系，以及常见配置方案。

---

## 参数总览

通过 `Config` 结构体（`config.go`）统一管理所有参数：

```go
type Config struct {
    Width           int      // 节点分支因子（默认 256）
    Rate            int      // RS 编码扩展倍数（默认 8）
    FRIRounds       int      // FRI 折叠轮数（默认 11）
    QueriesPerRound int      // 每轮查询次数（默认 3）
    MaxTreeDepth    int      // 树最大深度（默认 16）
    HashType        HashType // 哈希函数类型（默认 Poseidon2）
    FinalPolyDegree int      // FRI 最终多项式最大度（默认 1）
}
```

---

## 各参数详解

### `Width` — 分支因子

**定义**：每个 Verkle 节点的孩子数量，也是 RS 编码的输入长度（消息符号数）。

**约束**：
- 必须是 2 的幂（NTT 要求）
- `Width × Rate ≤ 2^{27}`（BabyBear NTT 上限）
- 键的每个字节用作子节点下标，`Width = 256`（$2^8$）与字节正好匹配

**取值影响**：

| Width | 优点 | 缺点 |
|-------|------|------|
| 64 | 证明更小（FRI 度数更低）| 树更深，路径更长 |
| 256 | 字节键自然映射，树浅（推荐） | — |
| 1024 | 树极浅 | NTT 点数更多，RS 编码更慢 |

**修改方式**：

```go
cfg := starkverkle.DefaultConfig()
cfg.Width = 1024  // 注意同时调整 FRIRounds

// FRI 需满足：2^FRIRounds = Width × Rate
cfg.FRIRounds = 13  // log₂(1024 × 8) = 13
```

---

### `Rate` — 编码率

**定义**：RS 码字长度与消息长度的比值。`CodewordLen = Width × Rate`。

**约束**：必须是 2 的幂（$\geq 2$）

**取值影响**：

| Rate | 码字长度（Width=256） | 安全性 | 证明大小 | 编码速度 |
|------|----------------------|--------|----------|---------|
| 2 | 512 | 低（不推荐用于生产） | 小 | 快 |
| 4 | 1024 | 中 | 中 | 中 |
| **8** | **2048（推荐）** | **高** | **标准** | **中** |
| 16 | 4096 | 极高 | 大 | 慢 |

**数学关系**：

FRI 每轮查询的"跑路概率"（prover 通过验证但实际非低度）为 $\rho = 1/\text{Rate}$。Rate 越大，$\rho$ 越小，每轮安全性越高，因此在相同查询次数下安全性更好。

**修改方式**：

```go
cfg.Rate = 4       // 快速模式（降低安全参数）
cfg.FRIRounds = 10 // log₂(256 × 4) = 10
```

---

### `FRIRounds` — 折叠轮数

**定义**：FRI 协议中执行折叠的轮数。

**正确取值**：

$$\text{FRIRounds} = \log_2(\text{Width} \times \text{Rate}) - \log_2(\text{FinalPolyDegree} + 1)$$

对于默认参数（Width=256, Rate=8, FinalPolyDegree=1）：
$$\text{FRIRounds} = \log_2(2048) - \log_2(2) = 11 - 1 = 10$$

> **注意**：代码目前使用 `FRIRounds = 11` → 最终折叠到 1 个点，此时 INTT 后只有 1 个系数，`FinalPolyDegree+1=2` 会越界（已修复为取 min）。严谨配置应使 $2^{11-\text{FRIRounds}} = \text{FinalPolyDegree}+1$。

**影响**：
- 轮数不足 → 最终多项式度数过高 → Verifier 拒绝
- 轮数过多 → 折叠到空数组，panic

---

### `QueriesPerRound` — 每轮查询次数

**定义**：每轮 FRI 中 Verifier 随机查询的位置数。

**安全性计算**：

总"跑路概率"（sound error）$\leq \rho^{Q \cdot R}$，其中 $Q$ = QueriesPerRound，$R$ = FRIRounds，$\rho$ = Rate 的倒数：

| Rate | Q | R | Sound Error |
|------|---|---|-------------|
| 8 | 3 | 11 | $(1/8)^{33} ≈ 2^{-99}$ |
| 8 | 4 | 11 | $(1/8)^{44} ≈ 2^{-132}$ |
| 4 | 5 | 11 | $(1/4)^{55} ≈ 2^{-110}$ |

**实际使用**：

- 生产环境（128-bit 安全）：`QueriesPerRound = 3`（Rate=8）
- 更高安全需求：`QueriesPerRound = 4` 或 `5`
- 开发/测试（快速验证）：`QueriesPerRound = 1`

**对证明大小的影响**（每额外一次查询，每轮增加）：

```
1次查询 ≈ 2个值(4B×2) + 2条Merkle路径(log₂2048 × 32B × 2) ≈ 704B
```

$Q=3$ 的总 FRI 证明：$3 \times 11 \times 704 \approx 23\text{ KB}$

---

### `MaxTreeDepth` — 最大树深

**定义**：Verkle Tree 支持的最大层数（等价于键字节长度上限）。

对于 Ethereum 状态树，256 位键（32 字节）需要 `MaxTreeDepth ≥ 32`（若 Width=256，每字节一层）。

**内存影响**：深度增加不影响单个节点内存，只影响最长路径中的节点数量。

---

### `HashType` — 哈希函数类型

| 类型 | 特点 | 适用场景 |
|------|------|----------|
| `HashPoseidon2`（推荐） | 域原生，无需转换，最快 | 生产环境，ZK 友好 |
| `HashBlake3` | **当前版本未实现**，调用 `Validate()` 将返回错误 | — |
| `HashSHA3` | 标准兼容，最慢 | 互操作性需求，测试 |

> 修改哈希类型需同时更新 Poseidon2 参数（不同哈希函数的 `FieldDigest` 大小可能不同）。

---

### `FinalPolyDegree` — 最终多项式最大度

**定义**：FRI 折叠结束时，允许的最终多项式度数上限。

- `FinalPolyDegree = 0`：折叠到常数多项式（最严格，证明最小）**（实现中的默认值）**
- `FinalPolyDegree = 1`：折叠到线性多项式（保留1个额外系数）

**约束**：`FinalPolyDegree + 1` 必须是 **2 的幂**（即只允许 `0` 或 `1`）。其他值会导致 `Validate()` 返回 `ErrInvalidFinalPolyDegree`，因为 FRI 折叠协议要求最终码字长度为 2 的幂才能在整数轮数后精确终止。

**建议**：始终使用默认值 `1`（或最高安全性时用 `0`），不要设置为其他值。

---

## 预设配置方案

### 方案 A：默认生产配置（推荐）

```go
cfg := starkverkle.DefaultConfig()
// Width=256, Rate=8, FRIRounds=11, QueriesPerRound=3
// 安全性：~99-bit（声音错误 2^{-99}）
// 证明大小：~23KB/层，~185KB × 8层
```

### 方案 B：高安全方案

```go
cfg := &starkverkle.Config{
    Width:           256,
    Rate:            8,
    FRIRounds:       11,
    QueriesPerRound: 4,       // ← 提升到 4 次
    MaxTreeDepth:    16,
    HashType:        starkverkle.HashPoseidon2,
    FinalPolyDegree: 1,
}
// 安全性：~132-bit
// 证明大小：~30KB/层（比默认大 ~30%）
```

### 方案 C：快速开发/测试方案

```go
cfg := &starkverkle.Config{
    Width:           256,
    Rate:            4,       // ← 降低编码率
    FRIRounds:       10,      // ← log₂(256×4) = 10
    QueriesPerRound: 1,       // ← 仅 1 次查询（不安全！）
    MaxTreeDepth:    8,
    HashType:        starkverkle.HashPoseidon2,
    FinalPolyDegree: 1,
}
// 用于功能测试，不可用于生产
// 证明速度：~4× 快于默认方案
```

### 方案 D：宽节点方案（Width=1024）

```go
cfg := &starkverkle.Config{
    Width:           1024,
    Rate:            8,
    FRIRounds:       13,      // log₂(1024×8) = 13
    QueriesPerRound: 3,
    MaxTreeDepth:    4,       // 1024-ary 树 4 层可索引 1024^4 ≈ 10^12 个键
    HashType:        starkverkle.HashPoseidon2,
    FinalPolyDegree: 1,
}
// 更浅的树，路径更短，整体证明更小
// 但单层 NTT 规模更大（8192 点），单层生成更慢
```

---

## 参数验证

`Config.Validate()` 会检查：

```
✓ Width > 0 且是 2 的幂
✓ Rate > 0 且是 2 的幂  
✓ Width × Rate ≤ 2^27（BabyBear NTT 上限）
✓ FRIRounds > 0
✓ QueriesPerRound > 0
✓ MaxTreeDepth > 0
✓ FinalPolyDegree ≥ 0
```

---

## 域切换指南（从 BabyBear 迁移到 Goldilocks64）

若未来需要迁移到 Goldilocks64 域（$p = 2^{64} - 2^{32} + 1$），需要修改：

1. `field/babybear.go` → 新建 `field/goldilocks.go`，`Element` 改为 `uint64`
2. `hash/poseidon2/params.go` → 替换为 Goldilocks64 参数的轮常数
3. `rs/encoder.go` → NTT 调用不变（接口兼容），但 `MaxNTTSize` = $2^{32}$（更大域）
4. `config.go` 中 `Modulus` 相关断言需更新

Goldilocks64 优势：支持更大的 NTT（最大 $2^{32}$ 点），允许更大的 Width（如 65536），树可以更浅。

---

## 参数决策树

```
我需要后量子安全的 Verkle Tree
              │
    ┌─────────┴────────┐
    │                  │
生产环境           开发/测试
    │                  │
默认配置：          Rate=4, Q=1
Width=256,          快速迭代
Rate=8, Q=3
    │
    ├── 更高安全 → Q=4 或 Q=5
    └── 更浅的树 → Width=1024, FRIRounds=13
```
