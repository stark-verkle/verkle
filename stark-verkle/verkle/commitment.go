// Package verkle - commitment.go 实现 Verkle 节点的向量承诺和证明结构。
package verkle

import (
	"github.com/stark-verkle/fri"
	"github.com/stark-verkle/hash"
)

// NodeCommitment 表示单个 Verkle 节点的完整承诺
// 包含向量承诺（Poseidon2 Merkle Root）和 RS codeword 的 Merkle Root
type NodeCommitment struct {
	// VectorRoot 子节点向量的 Poseidon2 Merkle Root（向量承诺）
	VectorRoot hash.FieldDigest
	// CodewordRoot RS 编码后 codeword 的 Merkle Root（用于 FRI 查询）
	CodewordRoot hash.FieldDigest
}

// NodeEvalProof 是针对某个子节点位置的完整求值证明
type NodeEvalProof struct {
	// ChildIndex 被证明子节点的位置（0 ~ Width-1）
	ChildIndex int
	// ChildHash 该位置子节点的哈希值
	ChildHash hash.FieldDigest
	// VectorMerklePath 从 ChildHash 到 VectorRoot 的 Merkle 路径（在 256 叶子向量承诺树中）
	VectorMerklePath *hash.MerklePath
	// CodewordMerklePath codeword 中位置 ChildIndex*Rate 处的 Merkle 路径（在 2048 叶子 RS codeword 树中）
	// 验证器用此路径绑定 FRI 低度性证明与被打开的具体向量槽位
	CodewordMerklePath *hash.MerklePath
	// FRIProof 低度性证明（证明整个 codeword = RS(子向量)）
	FRIProof *fri.Proof
}

// VerkleProof 是完整的 Verkle Tree 路径证明
// 包含从根到叶子路径上每一层的承诺和求值证明
type VerkleProof struct {
	// Key 被证明的完整键（原始字节）
	Key []byte
	// Value 叶子保存的 32 字节值
	Value [32]byte
	// Depth 路径层数（= 树深）
	Depth int
	// NodeCommitments 路径上每层节点的承诺（长度 = Depth）
	NodeCommitments []NodeCommitment
	// EvalProofs 路径上每层的求值证明（长度 = Depth）
	EvalProofs []NodeEvalProof
}

// SerializedVerkleProof 是 VerkleProof 的可序列化版本（msgpack）
type SerializedVerkleProof struct {
	// Version 序列化版本号（用于前向兼容）
	Version uint8 `msgpack:"v"`
	// Key 键（字节序列）
	Key []byte `msgpack:"k"`
	// Value 值（32字节）
	Value [32]byte `msgpack:"val"`
	// Depth 深度
	Depth int `msgpack:"d"`
	// The following are flattened serializations of NodeCommitments and EvalProofs
	// 为简化实现，使用字节切片存储
	CommitmentsData []byte `msgpack:"cd"`
	ProofsData      []byte `msgpack:"pd"`
}

// ProofVersion 当前序列化版本号
const ProofVersion uint8 = 1

// EstimateSize 估算证明的字节大小（用于监控）
// 精确大小需要序列化后获取
func (p *VerkleProof) EstimateSize() int {
	// 每层约 25KB（经验值）
	return p.Depth * 25 * 1024
}
