// Package hash - merkle.go 实现基于 Poseidon2 的 Merkle Tree。
//
// 特性：
//   - 使用 cache-friendly 数组布局（所有节点）
//   - 支持生成和验证 Merkle 路径证明
//   - 提供 VectorCommitment 接口（256 元素向量承诺）
//   - 线程安全（只读操作）
package hash

import (
	"github.com/stark-verkle/field"
)

// MerkleTree 使用 Poseidon2 构建的 Merkle Tree
// 内部以数组形式存储（索引 1 为根，叶子从 n 开始）
type MerkleTree struct {
	// nodes 存储所有节点的 FieldDigest（1-indexed，树形数组）
	// nodes[1] = 根；nodes[i] 的子节点是 nodes[2i] 和 nodes[2i+1]
	nodes []FieldDigest
	// n 叶子节点数量（必须是 2 的幂）
	n int
	// hasher 哈希函数实例
	hasher Hasher
}

// MerklePath 是从叶子到根的证明路径
type MerklePath struct {
	// Siblings 兄弟节点哈希列表（从叶子到根）
	Siblings []FieldDigest
	// Directions 方向标记：true 表示当前节点在右侧（兄弟在左）
	// false 表示当前节点在左侧（兄弟在右）
	Directions []bool
	// LeafIndex 叶子的原始索引
	LeafIndex int
}

// NewMerkleTree 从叶子哈希列表构建 Merkle Tree
// leaves 长度必须是 2 的幂（不足时在内部填充零摘要）
func NewMerkleTree(leaves []FieldDigest, hasher Hasher) *MerkleTree {
	if hasher == nil {
		hasher = DefaultHasher()
	}
	n := nextPowerOfTwo(len(leaves))
	// 1-indexed 数组：总节点数 = 2n
	nodes := make([]FieldDigest, 2*n)

	// 填充叶子节点（nodes[n..2n-1]）
	for i := 0; i < len(leaves); i++ {
		nodes[n+i] = leaves[i]
	}
	// 未填充的叶子保持零值

	// 从下往上构建内部节点
	for i := n - 1; i >= 1; i-- {
		nodes[i] = hasher.Hash2(nodes[2*i], nodes[2*i+1])
	}

	return &MerkleTree{
		nodes:  nodes,
		n:      n,
		hasher: hasher,
	}
}

// NewMerkleTreeFromBytes 从字节切片（每个叶子 32 字节）构建 Merkle Tree
func NewMerkleTreeFromBytes(leafBytes [][]byte, hasher Hasher) *MerkleTree {
	if hasher == nil {
		hasher = DefaultHasher()
	}
	leaves := make([]FieldDigest, len(leafBytes))
	for i, b := range leafBytes {
		leaves[i] = hasher.BytesToFieldDigest(hasher.HashBytes(b))
	}
	return NewMerkleTree(leaves, hasher)
}

// NewMerkleTreeFromElements 从域元素切片（每个叶子一个 FieldElement）构建 Merkle Tree
// 每个叶子是单个域元素的 Poseidon2 哈希
func NewMerkleTreeFromElements(elems []field.Element, hasher Hasher) *MerkleTree {
	if hasher == nil {
		hasher = DefaultHasher()
	}
	leaves := make([]FieldDigest, len(elems))
	for i, e := range elems {
		leaves[i] = hasher.HashFields([]field.Element{e})
	}
	return NewMerkleTree(leaves, hasher)
}

// Root 返回 Merkle Tree 的根哈希
func (t *MerkleTree) Root() FieldDigest {
	if len(t.nodes) < 2 {
		return FieldDigest{}
	}
	return t.nodes[1]
}

// RootBytes 返回 Merkle Tree 根哈希的字节表示（32 字节）
func (t *MerkleTree) RootBytes() Digest {
	return t.hasher.FieldDigestToBytes(t.Root())
}

// GetProof 生成叶子 index 的 Merkle 路径证明
// index 是 0-based 的叶子索引
func (t *MerkleTree) GetProof(index int) *MerklePath {
	if index < 0 || index >= t.n {
		return nil
	}

	depth := log2(t.n)
	siblings := make([]FieldDigest, depth)
	directions := make([]bool, depth)

	pos := t.n + index
	for level := 0; level < depth; level++ {
		// 兄弟节点
		if pos%2 == 0 {
			// 当前在左（偶数索引），兄弟在右
			siblings[level] = t.nodes[pos+1]
			directions[level] = false
		} else {
			// 当前在右（奇数索引），兄弟在左
			siblings[level] = t.nodes[pos-1]
			directions[level] = true
		}
		pos /= 2
	}

	return &MerklePath{
		Siblings:   siblings,
		Directions: directions,
		LeafIndex:  index,
	}
}

// Leaf 返回指定索引的叶子哈希
func (t *MerkleTree) Leaf(index int) FieldDigest {
	if index < 0 || index >= t.n {
		return FieldDigest{}
	}
	return t.nodes[t.n+index]
}

// Len 返回叶子节点数量
func (t *MerkleTree) Len() int {
	return t.n
}

// VerifyProof 验证 Merkle 路径证明
// root 是树的根哈希，leafHash 是被证明的叶子哈希
func VerifyProof(root FieldDigest, leafHash FieldDigest, proof *MerklePath, hasher Hasher) bool {
	if hasher == nil {
		hasher = DefaultHasher()
	}
	if proof == nil || len(proof.Siblings) != len(proof.Directions) {
		return false
	}

	current := leafHash
	for i, sibling := range proof.Siblings {
		if proof.Directions[i] {
			// 当前节点在右，兄弟在左
			current = hasher.Hash2(sibling, current)
		} else {
			// 当前节点在左，兄弟在右
			current = hasher.Hash2(current, sibling)
		}
	}

	// 比较计算的根与已知根
	for i := range current {
		if !current[i].Equal(root[i]) {
			return false
		}
	}
	return true
}

// VerifyProofBytes 验证 Merkle 路径证明（字节接口）
func VerifyProofBytes(rootBytes Digest, leafBytes Digest, proof *MerklePath, hasher Hasher) bool {
	if hasher == nil {
		hasher = DefaultHasher()
	}
	root := hasher.BytesToFieldDigest(rootBytes)
	leaf := hasher.BytesToFieldDigest(leafBytes)
	return VerifyProof(root, leaf, proof, hasher)
}

// --- VectorCommitment 接口 ---

// VectorCommitment 提供对 256 个元素向量的哈希承诺
// 实现：Poseidon2 Merkle Tree（8 层，256 叶子）
type VectorCommitment struct {
	tree *MerkleTree
}

// NewVectorCommitment 从 256 个域元素构建向量承诺
// elements 必须恰好是 Width 个（由调用方保证）
func NewVectorCommitment(elements []field.Element, hasher Hasher) *VectorCommitment {
	if hasher == nil {
		hasher = DefaultHasher()
	}
	leaves := make([]FieldDigest, len(elements))
	for i, e := range elements {
		leaves[i] = hasher.HashFields([]field.Element{e})
	}
	return &VectorCommitment{
		tree: NewMerkleTree(leaves, hasher),
	}
}

// NewVectorCommitmentFromDigests 从 256 个哈希摘要构建向量承诺（孩子节点哈希）
func NewVectorCommitmentFromDigests(digests []FieldDigest, hasher Hasher) *VectorCommitment {
	if hasher == nil {
		hasher = DefaultHasher()
	}
	return &VectorCommitment{
		tree: NewMerkleTree(digests, hasher),
	}
}

// Root 返回向量承诺的根（Merkle Root）
func (vc *VectorCommitment) Root() FieldDigest {
	return vc.tree.Root()
}

// GetProof 生成位置 i 的向量承诺证明
func (vc *VectorCommitment) GetProof(i int) *MerklePath {
	return vc.tree.GetProof(i)
}

// Tree 返回底层 Merkle Tree（用于深度访问）
func (vc *VectorCommitment) Tree() *MerkleTree {
	return vc.tree
}

// --- 辅助函数 ---

// nextPowerOfTwo 返回不小于 n 的最小 2 的幂
func nextPowerOfTwo(n int) int {
	if n <= 1 {
		return 1
	}
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

// log2 计算 n（2的幂）的对数
func log2(n int) int {
	k := 0
	for n > 1 {
		n >>= 1
		k++
	}
	return k
}
