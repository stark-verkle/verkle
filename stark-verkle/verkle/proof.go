// Package verkle - proof.go 实现 Verkle 证明的生成、验证和序列化。
package verkle

import (
	"bytes"

	"github.com/stark-verkle/field"
	"github.com/stark-verkle/fri"
	"github.com/stark-verkle/hash"
	"github.com/vmihailenco/msgpack/v5"
)

// generateNodeProof 为树中某个内部节点的第 childIndex 个子节点生成求值证明。
// 注意：该辅助函数仅供外部工具（如独立验证器）使用。
// 主流程应通过 Tree.GetProof 生成证明，以确保 friParams.Rate 一致。
func generateNodeProof(
	node *Node,
	childIndex int,
	rate int, // 必须与 friParams.Rate 一致，以保证 codeword 的 systematic 性质
	prover *fri.Prover,
	transcript *fri.Transcript,
) (*NodeEvalProof, error) {
	// 1. 获取向量 Merkle 路径（从 ChildHash 到 VectorRoot，256 叶子向量承诺树）
	vc := node.VectorCommitment()
	if vc == nil {
		return nil, ErrNodeNotCommitted
	}
	vectorPath := vc.GetProof(childIndex)

	// 2. 获取该节点的域元素（子节点哈希的域元素表示）
	fieldElems := node.FieldElements()
	if len(fieldElems) == 0 {
		return nil, ErrNodeNotCommitted
	}

	// 3. systematic RS 编码 + 生成 FRI 证明
	// systematic 性质保证 codeword[childIndex * rate] = fieldElems[childIndex]
	encoder := newEncoder(node.width, rate)
	codeword, err := encoder.Encode(fieldElems)
	if err != nil {
		return nil, err
	}

	// codeword 绑定位置 = childIndex * rate（systematic 编码的定位点）
	codewordBindingIdx := childIndex * rate
	friProof, codewordPath, err := prover.ProveEvaluation(codeword, codewordBindingIdx, transcript)
	if err != nil {
		return nil, err
	}

	return &NodeEvalProof{
		ChildIndex:         childIndex,
		ChildHash:          node.GetChildHash(childIndex),
		VectorMerklePath:   vectorPath,
		CodewordMerklePath: codewordPath,
		FRIProof:           friProof,
	}, nil
}

// verifyNodeProof 验证单个节点的求值证明。
// 语义与 Tree.VerifyProof 中的 [检查 5] 保持一致：
//   - ChildHash 直接作为叶子验证（NewVectorCommitmentFromDigests 存储原始 FieldDigest）
//   - CodewordRoot 与 FRIProof.InitialMerkleRoot 必须一致
//   - codeword 绑定位置 childIndex * rate 处的叶子与 ChildHash 推导出的域元素匹配
func verifyNodeProof(
	commitment NodeCommitment,
	proof *NodeEvalProof,
	rate int, // 必须与生成时使用的 friParams.Rate 一致
	verifier *fri.Verifier,
	transcript *fri.Transcript,
	hasher hash.Hasher,
) bool {
	// FRIProof 和 CodewordMerklePath 是强制组件，任何一个为 nil 都直接拒绝
	if proof.FRIProof == nil || proof.CodewordMerklePath == nil {
		return false
	}

	// 1. CodewordRoot 一致性：必须与 FRIProof.InitialMerkleRoot 相同
	if commitment.CodewordRoot != proof.FRIProof.InitialMerkleRoot {
		return false
	}

	// 2. codeword 槽位绑定：
	// codeword[childIndex * rate] = fieldElems[childIndex] = hasher.HashFields(ChildHash[:])[0]
	// codeword 树叶子 = hasher.HashFields([]field.Element{fieldElems[childIndex]})
	derivedFieldElem := hasher.HashFields(proof.ChildHash[:])[0]
	expectedLeaf := hasher.HashFields([]field.Element{derivedFieldElem})
	if !hash.VerifyProof(commitment.CodewordRoot, expectedLeaf, proof.CodewordMerklePath, hasher) {
		return false
	}

	// 3. 向量 Merkle 路径：ChildHash 直接作为叶子（不额外哈希）
	if !hash.VerifyProof(commitment.VectorRoot, proof.ChildHash, proof.VectorMerklePath, hasher) {
		return false
	}

	// 4. FRI 低度性证明
	if !verifier.Verify(proof.FRIProof, transcript) {
		return false
	}

	return true
}

// MarshalProof 将 VerkleProof 序列化为字节切片（msgpack 格式）
func MarshalProof(proof *VerkleProof) ([]byte, error) {
	if proof == nil {
		return nil, ErrInvalidProof
	}

	// 将 NodeCommitments 序列化
	commitmentsData, err := marshalCommitments(proof.NodeCommitments)
	if err != nil {
		return nil, err
	}

	// 将 EvalProofs 序列化（简化版：仅序列化关键字段）
	proofsData, err := marshalEvalProofs(proof.EvalProofs)
	if err != nil {
		return nil, err
	}

	sp := &SerializedVerkleProof{
		Version:         ProofVersion,
		Key:             proof.Key,
		Value:           proof.Value,
		Depth:           proof.Depth,
		CommitmentsData: commitmentsData,
		ProofsData:      proofsData,
	}

	return msgpack.Marshal(sp)
}

// UnmarshalProof 从字节切片反序列化 VerkleProof
func UnmarshalProof(data []byte) (*VerkleProof, error) {
	var sp SerializedVerkleProof
	if err := msgpack.Unmarshal(data, &sp); err != nil {
		return nil, ErrUnmarshal
	}
	if sp.Version != ProofVersion {
		return nil, ErrVersionMismatch
	}

	commitments, err := unmarshalCommitments(sp.CommitmentsData)
	if err != nil {
		return nil, err
	}

	evalProofs, err := unmarshalEvalProofs(sp.ProofsData)
	if err != nil {
		return nil, err
	}

	return &VerkleProof{
		Key:             sp.Key,
		Value:           sp.Value,
		Depth:           sp.Depth,
		NodeCommitments: commitments,
		EvalProofs:      evalProofs,
	}, nil
}

// marshalCommitments 序列化 NodeCommitment 列表
func marshalCommitments(comms []NodeCommitment) ([]byte, error) {
	var buf bytes.Buffer
	for _, c := range comms {
		// VectorRoot: 8 × 4 字节
		for _, e := range c.VectorRoot {
			b := e.Marshal()
			buf.Write(b[:])
		}
		// CodewordRoot: 8 × 4 字节
		for _, e := range c.CodewordRoot {
			b := e.Marshal()
			buf.Write(b[:])
		}
	}
	return buf.Bytes(), nil
}

// unmarshalCommitments 反序列化 NodeCommitment 列表
func unmarshalCommitments(data []byte) ([]NodeCommitment, error) {
	const commitmentSize = 64 // 2 × 8 × 4 字节
	if len(data)%commitmentSize != 0 {
		return nil, ErrInvalidProof
	}
	n := len(data) / commitmentSize
	result := make([]NodeCommitment, n)
	for i := range result {
		offset := i * commitmentSize
		// VectorRoot
		for j := range result[i].VectorRoot {
			var b [4]byte
			copy(b[:], data[offset+j*4:])
			result[i].VectorRoot[j] = unmarshalFieldElem(b)
		}
		// CodewordRoot
		base := offset + 32
		for j := range result[i].CodewordRoot {
			var b [4]byte
			copy(b[:], data[base+j*4:])
			result[i].CodewordRoot[j] = unmarshalFieldElem(b)
		}
	}
	return result, nil
}

// marshalEvalProofs 序列化 EvalProof 列表（包含完整的 VectorMerklePath、CodewordMerklePath 和 FRIProof）
func marshalEvalProofs(proofs []NodeEvalProof) ([]byte, error) {
	type serializedEvalProof struct {
		ChildIndex         int              `msgpack:"ci"`
		ChildHash          hash.FieldDigest `msgpack:"ch"`
		VectorMerklePath   []byte           `msgpack:"vmp"` // msgpack 编码的 *hash.MerklePath
		CodewordMerklePath []byte           `msgpack:"cmp"` // msgpack 编码的 *hash.MerklePath
		FRIProof           []byte           `msgpack:"fp"`  // msgpack 编码的 *fri.Proof
	}
	simplified := make([]serializedEvalProof, len(proofs))
	for i, p := range proofs {
		var vmpBytes []byte
		if p.VectorMerklePath != nil {
			var err error
			vmpBytes, err = msgpack.Marshal(p.VectorMerklePath)
			if err != nil {
				return nil, err
			}
		}
		var cmpBytes []byte
		if p.CodewordMerklePath != nil {
			var err error
			cmpBytes, err = msgpack.Marshal(p.CodewordMerklePath)
			if err != nil {
				return nil, err
			}
		}
		var fpBytes []byte
		if p.FRIProof != nil {
			var err error
			fpBytes, err = msgpack.Marshal(p.FRIProof)
			if err != nil {
				return nil, err
			}
		}
		simplified[i] = serializedEvalProof{
			ChildIndex:         p.ChildIndex,
			ChildHash:          p.ChildHash,
			VectorMerklePath:   vmpBytes,
			CodewordMerklePath: cmpBytes,
			FRIProof:           fpBytes,
		}
	}
	return msgpack.Marshal(simplified)
}

// unmarshalEvalProofs 反序列化 EvalProof 列表（恢复完整的 VectorMerklePath、CodewordMerklePath 和 FRIProof）
func unmarshalEvalProofs(data []byte) ([]NodeEvalProof, error) {
	type serializedEvalProof struct {
		ChildIndex         int              `msgpack:"ci"`
		ChildHash          hash.FieldDigest `msgpack:"ch"`
		VectorMerklePath   []byte           `msgpack:"vmp"`
		CodewordMerklePath []byte           `msgpack:"cmp"`
		FRIProof           []byte           `msgpack:"fp"`
	}
	var simplified []serializedEvalProof
	if err := msgpack.Unmarshal(data, &simplified); err != nil {
		return nil, ErrUnmarshal
	}
	result := make([]NodeEvalProof, len(simplified))
	for i, s := range simplified {
		ep := NodeEvalProof{
			ChildIndex: s.ChildIndex,
			ChildHash:  s.ChildHash,
		}
		if len(s.VectorMerklePath) > 0 {
			var vmp hash.MerklePath
			if err := msgpack.Unmarshal(s.VectorMerklePath, &vmp); err != nil {
				return nil, ErrUnmarshal
			}
			ep.VectorMerklePath = &vmp
		}
		if len(s.CodewordMerklePath) > 0 {
			var cmp hash.MerklePath
			if err := msgpack.Unmarshal(s.CodewordMerklePath, &cmp); err != nil {
				return nil, ErrUnmarshal
			}
			ep.CodewordMerklePath = &cmp
		}
		if len(s.FRIProof) > 0 {
			var fp fri.Proof
			if err := msgpack.Unmarshal(s.FRIProof, &fp); err != nil {
				return nil, ErrUnmarshal
			}
			ep.FRIProof = &fp
		}
		result[i] = ep
	}
	return result, nil
}

// 错误类型
var (
	ErrNodeNotCommitted = verkleError("node not committed, call Commit() first")
	ErrInvalidProof     = verkleError("invalid proof structure")
	ErrUnmarshal        = verkleError("unmarshal failed")
	ErrVersionMismatch  = verkleError("proof version mismatch")
)

type verkleError string

func (e verkleError) Error() string { return "verkle: " + string(e) }
