// Package fri 实现 FRI（Fast Reed-Solomon Interactive Oracle Proof）协议。
//
// FRI 协议是 STARK 证明系统的核心组件，用于证明：
// "一个 oracle 字符串对应于一个低度多项式的编码"
//
// 本实现：
//   - 使用 BabyBear 域 + Poseidon2 Merkle Tree
//   - Fiat-Shamir 变换（非交互式，使用 Poseidon2 海绵）
//   - 支持可配置的 Rate、轮数、每轮查询数
//   - 验证复杂度：O(QueriesPerRound × FRIRounds × log(Width×Rate))
package fri

import (
	"encoding/binary"

	"github.com/stark-verkle/field"
	"github.com/stark-verkle/hash"
	"github.com/stark-verkle/hash/poseidon2"
)

// Params FRI 协议参数
type Params struct {
	// Width 原始多项式的点数（= Verkle 节点宽度）
	Width int
	// Rate 编码率（= CodewordLen / Width）
	Rate int
	// FRIRounds 折叠轮数（通常 = log2(Width×Rate) - log2(FinalDegree+1)）
	FRIRounds int
	// QueriesPerRound 每轮随机查询数
	QueriesPerRound int
	// FinalPolyDegree 最终多项式的最大度数（通常为 1 或 0）
	FinalPolyDegree int
}

// DefaultParams 返回 Width=256, Rate=8 的默认参数
func DefaultParams() *Params {
	return &Params{
		Width:           256,
		Rate:            8,
		FRIRounds:       11,
		QueriesPerRound: 3,
		FinalPolyDegree: 0,
	}
}

// CodewordLen 返回 codeword 长度
func (p *Params) CodewordLen() int { return p.Width * p.Rate }

// RoundProof 存储 FRI 一轮折叠的证明
type RoundProof struct {
	// MerkleRoot 该轮 codeword 的 Merkle Root
	MerkleRoot hash.FieldDigest
	// Queries 该轮的查询结果（每组含原始位置和折叠后位置）
	Queries []QueryProof
}

// QueryProof 存储单次查询的两个对称位置的值和 Merkle 路径，以及折叠后的值
// FRI 折叠要求同时查询 i 和 i + n/2（对称点），并提供下一轮对应位置的值
type QueryProof struct {
	// IndexA 第一个查询位置（i）
	IndexA int
	// ValueA 位置 A 的域元素值
	ValueA field.Element
	// ProofA 位置 A 的 Merkle 路径
	ProofA *hash.MerklePath
	// IndexB 第二个查询位置（i + n/2）
	IndexB int
	// ValueB 位置 B 的域元素值
	ValueB field.Element
	// ProofB 位置 B 的 Merkle 路径
	ProofB *hash.MerklePath
	// FoldedValue 折叠后在下一轮 IndexA 位置的值（用于 Verifier 验证折叠关系）
	FoldedValue field.Element
	// FoldedProof 下一轮 IndexA 位置的 Merkle 路径（非最后一轮才有；最后一轮为 nil，由 FinalPoly 验证）
	FoldedProof *hash.MerklePath
}

// Proof 完整的 FRI 证明
type Proof struct {
	// Rounds 每轮折叠的证明
	Rounds []RoundProof
	// FinalPoly 最终低度多项式的系数（长度 <= FinalPolyDegree+1）
	FinalPoly []field.Element
	// InitialMerkleRoot 初始 codeword 的 Merkle Root（用于验证）
	InitialMerkleRoot hash.FieldDigest
}

// --- Fiat-Shamir Transcript ---

// Transcript 使用 Poseidon2 海绵模式实现 Fiat-Shamir 变换
// 保证所有挑战都是确定性的伪随机数
type Transcript struct {
	state poseidon2.State
}

// NewTranscript 创建新的 Fiat-Shamir Transcript
func NewTranscript(label []byte) *Transcript {
	t := &Transcript{}
	t.absorb(label)
	return t
}

// AbsorbFieldDigest 吸收 Merkle Root 到 transcript
func (t *Transcript) AbsorbFieldDigest(d hash.FieldDigest) {
	elems := make([]field.Element, len(d))
	copy(elems, d[:])
	t.absorbElems(elems)
}

// AbsorbBytes 吸收字节数组到 transcript
func (t *Transcript) AbsorbBytes(data []byte) {
	t.absorb(data)
}

// AbsorbUint32 吸收 uint32 到 transcript
func (t *Transcript) AbsorbUint32(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	t.absorb(b[:])
}

// ChallengeField 从 transcript 产生一个 BabyBear 域元素挑战
func (t *Transcript) ChallengeField() field.Element {
	// 挤出一个域元素
	t.squeeze()
	return t.state[0]
}

// ChallengeIndex 从 transcript 产生一个范围 [0, n) 内的整数挑战
func (t *Transcript) ChallengeIndex(n int) int {
	c := t.ChallengeField()
	return int(c.ToUint32()) % n
}

// ChallengeIndices 从 transcript 产生最多 count 个不重复的整数挑战（范围 [0, n)）
// 若 n < count，则返回 n 个（防止无限循环）
func (t *Transcript) ChallengeIndices(n, count int) []int {
	if n <= 0 {
		return nil
	}
	// 实际查询数不超过域大小
	actual := count
	if actual > n {
		actual = n
	}
	indices := make([]int, 0, actual)
	seen := make(map[int]bool)
	for len(indices) < actual {
		idx := t.ChallengeIndex(n)
		if !seen[idx] {
			seen[idx] = true
			indices = append(indices, idx)
		}
	}
	return indices
}

// absorb 吸收字节到海绵状态
func (t *Transcript) absorb(data []byte) {
	// 简化版：把字节转换为域元素后与状态 XOR
	for i := 0; i < len(data); i += 4 {
		end := i + 4
		if end > len(data) {
			end = len(data)
		}
		var b [4]byte
		copy(b[:], data[i:end])
		v := binary.LittleEndian.Uint32(b[:])
		t.state[0] = t.state[0].Add(field.NewElement(v))
		poseidon2.PermuteState(&t.state)
	}
}

// absorbElems 吸收域元素到海绵状态
func (t *Transcript) absorbElems(elems []field.Element) {
	for _, e := range elems {
		t.state[0] = t.state[0].Add(e)
		poseidon2.PermuteState(&t.state)
	}
}

// squeeze 执行一次置换（用于产生输出）
func (t *Transcript) squeeze() {
	poseidon2.PermuteState(&t.state)
}
