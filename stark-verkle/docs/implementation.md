# 实现详解

本文从代码层面逐包解析各模块的关键实现决策、数据结构和接口设计。

---

## 一、`field/` — 有限域

### 1.1 `babybear.go`：元素类型与基础运算

**类型定义**

```go
type Element uint32
```

BabyBear 元素用 `uint32` 直接存储，范围 $[0, p)$（标准形式，非 Montgomery 形式）。

> **历史取舍**：初始版本曾尝试 Montgomery 乘法（减少取模次数），但由于 `MontgomeryR` 常数计算错误导致一系列难以排查的算术 Bug。最终改为直接模乘（`uint64` 乘法后 `% p`），性能损失在可接受范围内，正确性更易保证。

**关键运算实现**

```go
// 加法：一次条件减法替代取模
func (a Element) Add(b Element) Element {
    sum := uint64(a) + uint64(b)
    if sum >= ModulusU64 { sum -= ModulusU64 }
    return Element(sum)
}

// 乘法：uint64 中间值防溢出
func (a Element) Mul(b Element) Element {
    return Element((uint64(a) * uint64(b)) % ModulusU64)
}

// 求逆：费马小定理
func (a Element) Inv() Element {
    return a.Exp(Modulus - 2)
}
```

**本原单位根**

```go
func PrimitiveRootOfUnity(k int) Element {
    // ω_k = g^{(p-1)/2^k} = 31^{15 × 2^{27-k}}
    g := NewElement(Generator) // g = 31
    exp := uint32(15) << uint32(TwoAdicity-k)
    return g.Exp(exp)
}
```

通过将指数 $15 \times 2^{27-k}$ 直接编码为 `uint32` 左移，避免了大整数运算。

### 1.2 `element.go`：批量操作与序列化

**多项式求值（Horner 方法）**

```go
func EvalPoly(coeffs []Element, x Element) Element {
    result := Zero()
    for i := len(coeffs) - 1; i >= 0; i-- {
        result = result.Mul(x).Add(coeffs[i])
    }
    return result
}
```

**序列化**：小端序 4 字节（与 BabyBear 的 `uint32` 布局一致）：

```go
func (e Element) Marshal() [4]byte {
    var b [4]byte
    binary.LittleEndian.PutUint32(b[:], uint32(e))
    return b
}
```

**位反转置换**（NTT 预处理，标准蝶形网络要求）：

```go
func BitReverse(a []Element) {
    n := len(a)
    logN := log2(n)
    for i := 0; i < n; i++ {
        j := reverseBits(uint(i), logN)
        if i < j { a[i], a[j] = a[j], a[i] }
    }
}
```

### 1.3 `fft.go`：NTT/INTT 实现

**Cooley-Tukey 迭代蝶形**（就地，缓存友好）：

每轮蝶形操作对连续的 `m = 2^s` 个元素分组处理，内循环对 `half = m/2` 个蝶形单元逐一计算。连续内存访问模式对 L1/L2 缓存友好。

**INTT 细节**：

使用共轭单位根 $\omega^{-1}$ 执行正向 NTT，最后乘以 $n^{-1}$：

```go
func INTT(a []Element) {
    // 与 NTT 相同，但每层 omega = PrimitiveRootOfUnity(s).Inv()
    // 最后归一化
    nInv := NewElement(uint32(len(a))).Inv()
    for i := range a { a[i] = a[i].Mul(nInv) }
}
```

**并行 NTT**（`NTTParallel`）：对 $n \geq 1024$ 的情况，在顶层（$s = \log_2 n$）使用 goroutine 并行处理各子问题。

---

## 二、`hash/poseidon2/` — Poseidon2 哈希

### 2.1 状态与置换

内部状态为 `[16]field.Element`（即 `State` 类型），置换就地操作：

```go
func permute(state *State) {
    // 前 R_F/2 = 4 次全轮
    for r := 0; r < FullRounds/2; r++ { fullRound(state, r) }
    // R_P = 22 次部分轮
    for r := 0; r < PartialRounds; r++ { partialRound(state, FullRounds/2+r) }
    // 后 R_F/2 = 4 次全轮
    for r := 0; r < FullRounds/2; r++ { fullRound(state, FullRounds/2+PartialRounds+r) }
}
```

**S-Box（x⁷）**实现为三次连乘：

```go
func sbox(x field.Element) field.Element {
    x2 := x.Mul(x)   // x²
    x4 := x2.Mul(x2) // x⁴
    x6 := x4.Mul(x2) // x⁶
    return x6.Mul(x)  // x⁷
}
```

### 2.2 外部线性层（M_E）

Poseidon2 使用 Plonky3 的 4×4 分块 MDS 矩阵。对 $t=16$ 的情况，矩阵分解为 4 个 $4\times4$ 块的 MDS 变换，避免 $O(t^2)$ 的全矩阵乘法。

### 2.3 参数（`params.go`）

480 个轮常数（30 轮 × 16 状态位）和 16 个内部对角元素在 `init()` 中预置，直接从 Plonky3 项目的 BabyBear/Poseidon2 参数派生。

### 2.4 对外接口

| 函数 | 说明 |
|------|------|
| `Hash(inputs []Element)` | 海绵模式，可变长度域元素输入 |
| `Hash2(left, right [8]Element)` | 两个摘要合并（用于 Merkle） |
| `HashBytes(data []byte)` | 字节输入，4字节一组转域元素 |
| `PermuteState(state *State)` | 导出的置换（供 FRI Transcript 使用） |

---

## 三、`hash/merkle.go` — Merkle Tree

### 3.1 `FieldDigest` 类型

```go
type FieldDigest [poseidon2.DigestSize]field.Element  // [8]Element = 8×4 = 32 字节
```

使用域元素（而非字节）存储摘要，避免了哈希链路上的类型转换，与 Poseidon2 的域运算完全兼容。

### 3.2 `VectorCommitment`

对 256 个 `FieldDigest` 构建的 Merkle Tree 封装：

```go
type VectorCommitment struct {
    tree *MerkleTree
}

func (vc *VectorCommitment) Root() FieldDigest
func (vc *VectorCommitment) GetProof(index int) *MerklePath
```

---

## 四、`rs/encoder.go` — Reed-Solomon 编码

### 4.1 设计选择

本实现选择**非系统化** RS 编码（non-systematic）：

- 将输入向量直接视为多项式系数（而非系统码点）
- 零填充后 NTT = 在 2048 个单位根处求值
- 对 FRI 协议，只需要低度性证明，系统化与否不影响安全性

### 4.2 接口

```go
func (e *Encoder) Encode(evaluations []field.Element) ([]field.Element, error)
func (e *Encoder) EncodePolynomialCoeffs(poly []field.Element) ([]field.Element, error)
func (e *Encoder) EvalAt(coeffs []field.Element, x field.Element) field.Element
```

---

## 五、`fri/` — FRI 协议

### 5.1 `fri.go`：Transcript 与类型

**FRI 证明数据结构**：

```
Proof
├── Rounds [11]RoundProof
│   ├── MerkleRoot  FieldDigest
│   └── Queries [3]QueryProof
│       ├── IndexA / ValueA / ProofA (MerklePath)
│       └── IndexB / ValueB / ProofB (MerklePath)
└── FinalPoly []Element  (最终多项式系数，len ≤ 2)
```

**Transcript（Fiat-Shamir）**：

Poseidon2 海绵作为随机预言机：
- `AbsorbFieldDigest`：将 8 个域元素吸收到状态并执行一次置换
- `ChallengeField`：squeeze 出 `state[0]` 并再次置换
- `ChallengeIndices(n, count)`：循环产生不重复随机下标，当 `n < count` 时优雅降级（不超过 n 个）

### 5.2 `folding.go`：折叠优化

**关键优化 1：`inv2` 预计算**

```go
// 错误：在循环内每次调用 Exp(p-2)（约 31 次模乘）
for i := 0; i < n; i++ {
    inv2 := field.NewElement(2).Inv()  // ← 每次都做
    ...
}

// 正确：循环外预计算一次
inv2 := field.NewElement(2).Inv()
for i := 0; i < n; i++ { ... }
```

**关键优化 2：域点求逆利用循环群性质**

```go
// 错误（慢）：调用 Fermat 求逆
xInv := domain[i].Inv()  // O(log p) 每次

// 正确（快）：NTT 域是循环群，ω^{-i} = ω^{|D|-i}
xInv := domain[(domLen-i)&(domLen-1)]  // O(1) 查表
```

对 2048 点第一轮折叠，此优化减少约 2000 次 Fermat 求逆（每次 ~31 次模乘），折叠从可能的秒级降至毫秒级。

### 5.3 `prover.go`：证明生成

每轮 Prover 流程：
1. 计算 `alpha = transcript.ChallengeField()`
2. 计算查询下标 `indices = transcript.ChallengeIndices(halfN, 3)`
3. 对每个查询下标采集 `(ValueA, ProofA, ValueB, ProofB)`
4. 调用 `Fold(codeword, alpha, domain)` → 新 codeword（长度减半）
5. 构建新的 Merkle Tree，吸收新 Root 到 Transcript

**最终多项式处理**：

经过 11 轮折叠后，codeword 从 2048 降至 1。对其 INTT 得到系数，取前 `min(FinalPolyDegree+1, len)` 个系数作为最终多项式。

### 5.4 `verifier.go`：证明验证

Verifier 完全重放 Fiat-Shamir（使用相同 Transcript 初始值和吸收序列），获得与 Prover 完全相同的挑战序列，然后逐步验证：

```go
// 验证每轮
for _, queryProof := range round.Queries {
    // 1. 验证 Merkle 路径
    ok = VerifyMerklePath(currentRoot, queryProof.ProofA, ...)
    // 2. 验证对称点路径
    ok = VerifyMerklePath(currentRoot, queryProof.ProofB, ...)
    // 3. 验证折叠关系（下一轮的值是否由当前值正确折叠得到）
    ok = CheckFoldingRelation(valueA, valueB, nextValue, alpha, domainPoint)
}
```

---

## 六、`verkle/` — Verkle Tree

### 6.1 `node.go`：节点结构

```go
type Node struct {
    mu sync.RWMutex   // 并发保护

    // 孩子节点（仅内部节点有）
    children    []*Node
    childHashes []hash.FieldDigest  // 子节点的承诺哈希
    
    // 叶子值（仅叶子节点有）
    leafValue *[32]byte
    
    // 已计算的承诺信息
    vectorCommitment *hash.VectorCommitment
    codeword        []field.Element   // RS 编码后的向量
    
    dirty bool        // 是否需要重新计算承诺
}
```

### 6.2 `tree.go`：API 设计

**Put 实现**：沿键路径逐字节向下，按需创建中间节点，在叶子存储值，沿路标记 `dirty`。

**Commit 递归**：

```go
func (n *Node) Commit(hasher, encoder) hash.FieldDigest {
    if !n.dirty { return cachedHash }

    if n.isLeaf() {
        // Poseidon2.HashBytes(leafValue) → FieldDigest
        return n.commitLeaf(hasher)
    }

    // 递归提交所有孩子
    for i, child := range n.children {
        if child != nil {
            n.childHashes[i] = child.Commit(hasher, encoder)
        }
    }
    return n.commitInternal(hasher, encoder)
}

func (n *Node) commitInternal(hasher, encoder) hash.FieldDigest {
    // 1. 构建 256 个域元素（子哈希的第一个域元素）
    elems := make([]field.Element, width)
    for i, h := range n.childHashes {
        elems[i] = h[0]  // 取摘要的第一个域元素
    }
    // 2. Merkle Tree on FieldDigests → VectorRoot
    n.vectorCommitment = hash.NewVectorCommitmentFromDigests(n.childHashes, hasher)
    // 3. RS 编码 → codeword
    n.codeword, _ = encoder.Encode(elems)
    // 4. Poseidon2 Merkle on codeword → CodewordRoot（嵌入返回的节点哈希）
    return computeNodeHash(n.vectorCommitment.Root(), codewordRoot, hasher)
}
```

**GetProof 实现**：

```go
func (t *Tree) GetProof(key []byte) (*VerkleProof, error) {
    // 沿路径收集每层的 (node, childIndex)
    var pathSteps []pathStep
    node := t.root
    for _, b := range key {
        idx := int(b)
        childNode := node.children[idx]
        pathSteps = append(pathSteps, pathStep{node, idx})
        node = childNode
    }

    // 对每层节点生成 (MerklePath, FRIProof)
    var pathProofs []NodeEvalProof
    for _, step := range pathSteps {
        merklePath := step.node.vectorCommitment.GetProof(step.childIdx)
        friProof := generateFRIProof(step.node.codeword, step.childIdx, friParams)
        pathProofs = append(pathProofs, NodeEvalProof{
            EvalIndex: step.childIdx,
            MerklePath: merklePath,
            FRIProof:   friProof,
        })
    }
    return buildVerkleProof(key, leafValue, pathSteps, pathProofs), nil
}
```

### 6.3 `proof.go`：序列化

使用 `msgpack/v5` 进行 VerkleProof 的二进制序列化。VerkleProof 包含大量嵌套结构（多层 × 多查询 × Merkle 路径），msgpack 的结构化编码比手写二进制效率高且维护成本低。

序列化前将 `FieldDigest`、`MerklePath`、`FRIProof` 转换为可序列化的 `SerializedVerkleProof`（全字节切片），反序列化后重建类型。

---

## 七、并发安全设计

| 组件 | 并发策略 |
|------|----------|
| `Node` | `sync.RWMutex`：多读单写（读哈希/写脏位） |
| `Tree` | `sync.RWMutex`：Get 读锁，Put/Commit 写锁 |
| `NTTParallel` | `sync.WaitGroup` + goroutine 分割子问题 |
| `MerkleTree` | 只读，建完后不可变，无锁 |
| `Transcript` | 非并发安全，每次 Prove/Verify 独立实例 |

---

## 八、关键常量与预置数据

| 文件 | 内容 |
|------|------|
| `field/babybear.go` | `Modulus = 2013265921`, `Generator = 31`, `TwoAdicity = 27` |
| `hash/poseidon2/params.go` | 480 个轮常数（30 轮 × 16）+ 16 个内部对角元素 |
| `fri/fri.go` | `DefaultParams()`: Width=256, Rate=8, FRIRounds=11, QueriesPerRound=3 |

---

## 九、测试覆盖情况

| 包 | 测试文件 | 测试数量 |
|----|----------|----------|
| `field/` | `field_test.go` | 7 个单元测试 + 3 个基准测试 |
| `examples/` | `simple_test.go` | 3 个集成测试 |
| `benchmark/` | `bench_test.go` | 6 个基准测试 + 1 个表格测试 |

**运行测试**：

```bash
# 全部测试
go test ./... -timeout 120s

# 集成示例（带详细输出）
go test ./examples/... -v -run TestSimpleInsertAndProve

# 基准测试（10 秒）
go test ./benchmark/... -bench=. -benchtime=10s

# 仅 field 单元测试
go test ./field/... -v
```
