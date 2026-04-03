# 算法详解

本文从数学角度深度解析 STARK-style Verkle Tree 的每个算法层次。

---

## 一、有限域：BabyBear

### 1.1 域定义

BabyBear 域使用素数：

$$p = 15 \times 2^{27} + 1 = 2{,}013{,}265{,}921$$

选择该素数的原因：
- $p - 1 = 15 \times 2^{27}$ 含有大的 2-幂分解，支持最大 $2^{27}$ 点 NTT
- $p < 2^{32}$，所有元素可用 `uint32` 存储
- 乘法可在 `uint64` 中完成，无需 128-bit 整数

### 1.2 基本运算

**加法**（支路消减）：
$$a + b = \begin{cases} a + b & \text{若 } a+b < p \\ a + b - p & \text{否则} \end{cases}$$

**减法**：
$$a - b = \begin{cases} a - b & \text{若 } a \geq b \\ a - b + p & \text{否则} \end{cases}$$

**乘法**（中间用 `uint64`）：
$$a \times b = (a \times b) \bmod p$$

实现时：`uint64(a) * uint64(b) % 2013265921`

**求逆**（费马小定理）：
$$a^{-1} = a^{p-2} \pmod{p}$$

使用快速幂完成，约 31 次模乘（`p-2` 有 31 个有效位）。

### 1.3 乘法群与单位根

$\mathbb{F}_p^*$ 的阶为 $p - 1 = 15 \times 2^{27}$，原根 $g = 31$。

**$2^k$ 次本原单位根**（用于 NTT）：

$$\omega_{2^k} = g^{(p-1)/2^k} = 31^{15 \times 2^{27-k}} \pmod{p}$$

性质：$\omega_{2^k}^{2^k} = 1$ 且 $\omega_{2^k}^j \neq 1$ 对 $0 < j < 2^k$ 成立。

---

## 二、数论变换（NTT）

### 2.1 定义

NTT 是有限域 $\mathbb{F}_p$ 上的离散傅里叶变换。给定多项式系数向量 $a = (a_0, \ldots, a_{n-1})$，输出求值向量 $\hat{a}$：

$$\hat{a}_j = \sum_{i=0}^{n-1} a_i \cdot \omega^{ij} \pmod{p}, \quad j = 0, 1, \ldots, n-1$$

其中 $\omega = \omega_{n}$ 是 $n$ 次本原单位根。

### 2.2 Cooley-Tukey 蝶形（迭代版）

本项目使用迭代 Cooley-Tukey（Decimation-In-Time，DIT）：

```
1. 位反转置换（BitReverse）输入数组
2. 逐层蝶形（s = 1 → log₂n）：
   m = 2^s（子问题大小）
   ω_m = PrimitiveRootOfUnity(s)   ← 该层单位根
   对每个蝶形 (j, j+m/2)：
     t = ω^j × a[j + m/2]
     a[j + m/2] = a[j] - t
     a[j]       = a[j] + t
```

**位反转置换**：对于 n 点 NTT，将下标 $i$ 的二进制表示反转，得到置换后的位置。

### 2.3 INTT

逆变换 = 正向 NTT（用 $\omega^{-1}$ 替换 $\omega$）+ 乘以归一化因子 $n^{-1}$：

$$a_i = \frac{1}{n} \sum_{j=0}^{n-1} \hat{a}_j \cdot \omega^{-ij} \pmod{p}$$

本实现在 INTT 完成后将所有元素乘以 $n^{-1} = n^{p-2} \bmod p$。

### 2.4 域扩展：ExpandDomain

给定 $n$ 个求值点，扩展到更大的 $m = n \times k$ 个点：

1. INTT 还原 $n$ 个系数
2. 在末尾零填充到 $m$
3. NTT 在 $m$ 个点上求值

---

## 三、Poseidon2 哈希函数

### 3.1 设计目标

Poseidon2 是为 ZK 证明系统设计的代数哈希函数，相较于 SHA-256：
- 对域元素的哈希效率高 10-50 倍（无需 bit 操作）
- 约束数量少（算术电路友好）
- 安全性等级 128-bit

### 3.2 参数（BabyBear t=16）

| 参数 | 值 | 说明 |
|------|----|------|
| 状态宽度 $t$ | 16 | 16 个 BabyBear 域元素 |
| 全轮数 $R_F$ | 8 | 前 4 轮 + 后 4 轮 |
| 部分轮数 $R_P$ | 22 | 仅对第 0 个元素施加 S-Box |
| S-Box | $x^7$ | BabyBear 上最小安全幂次 |
| 输出大小 | 8 个域元素 (256 bit) | 安全性 128-bit |

### 3.3 置换结构

Poseidon2 置换 $\pi: \mathbb{F}_p^{16} \to \mathbb{F}_p^{16}$：

```
全轮（前 R_F/2 = 4 轮）：
  ① 加轮常数：state[i] += RC[round][i]
  ② 全 S-Box：state[i] = state[i]^7  （对所有 i）
  ③ 外部线性层 M_E（16×16 矩阵-向量乘法）

部分轮（R_P = 22 轮）：
  ① 加轮常数（仅 state[0]）
  ② 部分 S-Box：state[0] = state[0]^7  （仅对 i=0）
  ③ 内部线性层 M_I（对角矩阵，更高效）

全轮（后 R_F/2 = 4 轮）：
  同前 R_F/2 轮
```

### 3.4 线性层

**外部线性层** $M_E$：

使用循环 MDS 矩阵。本实现采用 Plonky3 参考实现的分解算法，通过向量对称性以 $O(t)$ 操作完成 $O(t^2)$-sized 矩阵乘法。

**内部线性层** $M_I$：

$$M_I = \text{diag}(d_0, d_1, \ldots, d_{15}) + \mathbf{1}\mathbf{1}^T$$

其中 $d_i$ 为预置的对角元素。由于稀疏结构，计算只需：

1. 求和 $s = \sum_i \text{state}[i]$
2. $\text{state}[i] = s + d_i \times \text{state}[i]$

### 3.5 海绵模式（用于变长输入）

Poseidon2 以海绵模式处理变长输入：

```
初始化：state = [0; 16]
吸收：
  for chunk in input.chunks(16):
    state[0..16] ^= chunk  （XOR 到状态）
    permute(state)
挤出：
  return state[0..8]       （取前 8 个元素作为摘要）
```

### 3.6 用于 Merkle Tree

两子节点哈希合并：

```
Hash2(left[8], right[8]) → digest[8]
  state = [left[0..8] || right[0..8]]   ← 恰好 16 个元素
  permute(state)
  return state[0..8]
```

---

## 四、Merkle Tree

### 4.1 数组布局

使用 1-indexed 完全二叉树数组（二叉堆布局）：

```
nodes[1]        ← 根（Root）
nodes[2]  nodes[3]           ← 第 1 层
nodes[4]..nodes[7]           ← 第 2 层
...
nodes[n]..nodes[2n-1]        ← 叶子层（n = 2^k）
```

节点 $i$ 的子节点为 $2i$ 和 $2i+1$，父节点为 $\lfloor i/2 \rfloor$。

### 4.2 构建

从叶子向根归约：
$$\text{nodes}[i] = \text{Hash2}(\text{nodes}[2i],\; \text{nodes}[2i+1]), \quad i = n-1, \ldots, 1$$

### 4.3 路径证明（MerklePath）

证明叶子 $i$ 属于根的 Merkle 路径包含 $\log_2 n$ 个兄弟节点哈希：

```
index = i + n（数组中的叶子位置）
while index > 1:
  sibling = nodes[index ^ 1]    ← XOR 切换左右
  direction = (index % 2 == 1)  ← 当前是右子 → 兄弟在左
  path.append((sibling, direction))
  index /= 2
```

### 4.4 验证

```
hash = leaf_value
for (sibling, direction) in path:
  if direction:
    hash = Hash2(sibling, hash)   ← 兄弟在左
  else:
    hash = Hash2(hash, sibling)   ← 兄弟在右
return hash == root
```

---

## 五、Reed-Solomon 编码

### 5.1 基本原理

RS 编码将 $k$ 个消息符号编码为 $n \geq k$ 个码字符号。最小汉明距离 $d = n - k + 1$，可纠正 $\lfloor (n-k)/2 \rfloor$ 个错误。

在 FRI 协议中，RS 编码的关键作用不是纠错，而是**证明低度性**：

> 合法的 RS 码字必然对应一个最高次数 $< k$ 的多项式的完整 NTT 求值。

### 5.2 NTT 实现

本项目的 RS 编码是 **零填充 NTT**：

```
输入：v[0..255]（256 个域元素，作为多项式系数）
1. codeword = [v[0], ..., v[255], 0, ..., 0]  ← 零填充到 2048
2. NTT(codeword)                               ← 在 2048 个单位根上求值
输出：codeword[0..2047]（2048 个域元素）
```

**为什么可行？** 若 $v$ 的度数 $< 256$，则零填充后的多项式度数不变，NTT 求值在 2048 个点上得到合法的 RS 码字。

### 5.3 参数

| 参数 | 值 |
|------|----|
| 消息长度 $k$ | 256 |
| 码字长度 $n$ | 2048 |
| 编码率 $\rho = k/n$ | $1/8$ |
| 相对最小距离 | $1 - \rho = 7/8$ |

编码率 $\rho = 1/8$ 意味着：任意两个合法码字在至少 $7/8$ 的位置上不同，FRI 的随机查询采样非常高效。

---

## 六、FRI 协议

FRI（Fast Reed-Solomon Interactive Oracle Proof of Proximity）证明一个承诺的向量确实接近某个低度多项式的 RS 码字。

### 6.1 整体框架

```
Prover 已知：f，一个度 < d 的多项式在 2048 个点上的求值
目标：向 Verifier 证明这一事实，同时不泄露 f 的系数

交互协议（转化为非交互式 via Fiat-Shamir）：
  Round 0：Prover 提交 Merkle(codeword₀)，Verifier 给出随机 α₀
  Round 1: Prover 折叠得到 codeword₁（长度减半），提交 Merkle
  ...
  Round 10: Prover 折叠得到 codeword₁₀（长度 2），提交 Merkle
  Final:    Prover 直接发送最终多项式系数（长度 2）
  
  Verifier 随机查询每轮若干位置，检查折叠关系成立
```

### 6.2 FRI 折叠（核心数学）

给定当前 codeword $f = (f(\omega^0), f(\omega^1), \ldots, f(\omega^{2n-1}))$，和随机挑战 $\alpha$，折叠为：

$$g(\omega^{2i}) = \frac{f(\omega^i) + f(-\omega^i)}{2} + \alpha \cdot \frac{f(\omega^i) - f(-\omega^i)}{2 \omega^i}$$

其中 $-\omega^i = \omega^{i+n}$（因为 $\omega^n = -1$ 在 NTT 域中成立）。

**直觉**：将 $f(x)$ 分解为偶次项和奇次项：

$$f(x) = f_{\text{even}}(x^2) + x \cdot f_{\text{odd}}(x^2)$$

则 $g(y) = f_{\text{even}}(y) + \alpha \cdot f_{\text{odd}}(y)$ 将度从 $d$ 降至 $d/2$。

**工程优化**：调用 $\omega^{-i}$ 利用循环群性质：

$$\omega^{-i} = \omega^{|D|-i} \quad \Rightarrow \quad \text{domain}[(|D|-i) \;\&\; (|D|-1)]$$

避免了 Fermat 求逆的 $O(\log p)$ 模乘（每次 ~31 步）。

### 6.3 Fiat-Shamir Transcript

将交互式协议转化为非交互式：

```go
transcript := NewTranscript([]byte("stark-verkle-fri"))

// 每次 Prover 提交根哈希后吸收
transcript.AbsorbFieldDigest(merkleRoot)

// Verifier 的随机挑战由 transcript 生成
alpha := transcript.ChallengeField()
queryIndices := transcript.ChallengeIndices(halfN, 3)
```

Transcript 内部使用 Poseidon2 海绵：吸收所有公开信息，挤出伪随机挑战。双方使用相同逻辑重放即可得到相同挑战序列。

### 6.4 Prover 流程

```
输入：codeword (length 2048)，transcript

1. 构建 Merkle Tree₀，吸收 Root₀ 到 transcript
2. for round = 0 .. 10:
   a. alpha_r = transcript.ChallengeField()
   b. indices = transcript.ChallengeIndices(halfN, 3)
   c. 对每个 index：记录 ValueA (index), ValueB (index+halfN) 及其 Merkle 路径
   d. codeword = Fold(codeword, alpha_r, domain)    ← 长度减半
   e. domain   = GetFoldedDomain(domain)
   f. 构建 Merkle Tree_{r+1}，吸收 Root_{r+1}
3. INTT(finalCodeword) → 系数
4. 输出 finalPoly[0..min(2,len)]
```

### 6.5 Verifier 流程

```
输入：FRIProof，InitialMerkleRoot，transcript（重放）

1. 吸收 InitialMerkleRoot
2. for round = 0 .. 10:
   a. alpha_r = transcript.ChallengeField()        ← 重放，得到相同值
   b. indices = transcript.ChallengeIndices(...)
   c. for each (indexA, indexB) in queries:
      - 验证 indexA 的 Merkle 路径 ✓？
      - 验证 indexB 的 Merkle 路径 ✓？
      - 验证 CheckFoldingRelation(valueA, valueB, nextRoundValue, alpha, domainPoint) ✓？
   d. 吸收 nextRoot
3. 最终多项式度数 check：len(finalPoly) <= FinalPolyDegree+1
```

### 6.6 折叠关系验证（CheckFoldingRelation）

已知第 $r$ 轮的 $f(\omega^i)$、$f(\omega^{i+n})$ 和第 $r+1$ 轮的 $g(\omega^{2i})$，验证：

$$g(\omega^{2i}) \stackrel{?}{=} \frac{f(\omega^i) + f(\omega^{i+n})}{2} + \alpha \cdot \frac{f(\omega^i) - f(\omega^{i+n})}{2\omega^i}$$

---

## 七、Verkle Tree 证明结构

### 7.1 向量承诺

对于 256 个孩子哈希 $h_0, \ldots, h_{255}$，节点的向量承诺由两部分组成：

1. **VectorRoot**：$\text{MerkleRoot}(\text{Poseidon2}(h_0), \ldots, \text{Poseidon2}(h_{255}))$
2. **CodewordRoot**：$\text{MerkleRoot}(\text{NTT}(h_0, \ldots, h_{255}, 0, \ldots, 0))$

注意：$h_i$ 是子节点的 8 个域元素摘要，被映射为单个域元素后参与 RS 编码。

### 7.2 证明结构（VerkleProof）

```go
type VerkleProof struct {
    Key   []byte          // 原始键
    Value [32]byte        // 叶子的值
    Depth int             // 路径深度
    
    // 路径上每层的承诺与证明
    PathCommitments []NodeCommitment  // VectorRoot + CodewordRoot
    PathProofs      []NodeEvalProof   // MerklePath + FRIProof
}

type NodeEvalProof struct {
    EvalIndex   int           // 第 i 层取第 b_i 个孩子
    MerklePath  *MerklePath   // 在 VectorRoot Merkle Tree 中的路径
    FRIProof    *fri.Proof    // RS Codeword 的 FRI 低度性证明
}
```

### 7.3 证明的意义

一个合法的 VerkleProof 能够证明：

1. **数据完整性**：`Value` 是键 `Key` 对应叶子的真实存储值
2. **路径一致性**：沿路径的每个中间节点确实包含下一层的哈希（VectorRoot Merkle 路径）
3. **低度性**：每个节点的子哈希向量来自一个度数 $< 256$ 的多项式（FRI 证明）

---

## 八、端到端安全性论证

**定理**（非正式）：若 Poseidon2 是碰撞困难的，则本方案是正确且可靠的（sound）。

**论证**：
- Merkle Tree 承诺的绑定性来自哈希碰撞困难
- FRI 的可靠性来自以下事实：若 $f$ 不接近任何度数 $< d$ 的多项式，则以高概率至少有一个折叠查询不满足折叠关系
  - 每轮检测概率 $\geq 1 - \rho$（其中 $\rho = 1/8$ 为编码率）
  - $R=11$ 轮 × $Q=3$ 次查询 → 声音误差 $\leq \rho^{Q \cdot R} = (1/8)^{33} \approx 2^{-99}$

**Fiat-Shamir 安全性**：在随机预言机模型（ROM）下，Fiat-Shamir 变换将交互协议转化为安全的非交互协议，Poseidon2 在本场景中被建模为随机预言机。
