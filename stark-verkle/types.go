// Package starkverkle 定义 STARK-style Verkle Tree 的核心数据类型。
package starkverkle

// DigestSize 是哈希摘要的字节长度（256-bit 安全性）
const DigestSize = 32

// Digest 表示一个 32 字节的哈希摘要（向量承诺或 Merkle 节点）
type Digest [DigestSize]byte

// FieldElement 是 BabyBear 有限域中的一个元素（uint32，p = 2^31 - 1）
// 实际实现在 field/ 包，此处仅为类型别名用于顶层接口
type FieldElement = uint32

// Key 是 Verkle Tree 的键（任意字节序列，内部映射为路径）
type Key []byte

// Value 是叶子节点存储的值（32 字节）
type Value [32]byte

// NodeHash 是内部节点/叶子节点的哈希承诺（32 字节）
type NodeHash [32]byte

// MerklePath 表示 Merkle 证明路径中的一个节点
type MerklePathNode struct {
	// Sibling 是兄弟节点的哈希值
	Sibling Digest
	// IsLeft 表示当前节点是否在左边（false = 当前节点在左，sibling 在右）
	IsLeft bool
}

// MerklePath 是从叶子到根的 Merkle 证明路径
type MerklePath []MerklePathNode

// FRIQueryResult 存储 FRI 的单次查询结果（位置 + 值 + Merkle 路径）
type FRIQueryResult struct {
	// Index 查询位置（在当前折叠轮的 codeword 中的下标）
	Index uint32
	// Value 该位置的域元素值
	Value FieldElement
	// Proof 该值对应的 Merkle 路径
	Proof MerklePath
}

// FRIRoundProof 存储 FRI 一轮折叠的证明数据
type FRIRoundProof struct {
	// Root 该轮 codeword 的 Merkle Root
	Root Digest
	// Queries 该轮的所有随机查询结果（原始位置和折叠后位置）
	Queries []FRIQueryResult
}

// FRIProof 是完整的 FRI 证明
type FRIProof struct {
	// Rounds 每轮折叠的证明数据
	Rounds []FRIRoundProof
	// FinalPoly 最后剩余的常量多项式值（低度多项式的系数）
	FinalPoly []FieldElement
}

// VectorCommitment 是向量承诺（Merkle Root + RS codeword 的 Merkle Root）
type VectorCommitment struct {
	// VectorRoot 原始向量（256 个子节点哈希）的 Poseidon2 Merkle Root
	VectorRoot Digest
	// CodewordRoot RS 编码后 codeword 的 Merkle Root（用于 FRI 查询）
	CodewordRoot Digest
}

// EvalProof 是针对单个叶子位置的完整求值证明
type EvalProof struct {
	// Index 被证明的叶子在向量中的位置（0 ~ Width-1）
	Index uint32
	// Value 该位置的值（子节点哈希）
	Value Digest
	// VectorMerklePath 从该值到 VectorRoot 的 Merkle 路径
	VectorMerklePath MerklePath
	// FRIProof FRI 证明（证明整个 codeword 来自低度多项式）
	FRIProof FRIProof
}

// VerkleProof 是完整的 Verkle Tree 路径证明（包含多层 EvalProof）
type VerkleProof struct {
	// Key 被证明的键
	Key Key
	// Value 叶子节点存储的值
	Value Value
	// Depth 路径深度（层数）
	Depth int
	// PathCommitments 路径上每层节点的向量承诺
	PathCommitments []VectorCommitment
	// PathProofs 路径上每层的求值证明
	PathProofs []EvalProof
}
