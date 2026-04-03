// Package verkle 实现 STARK-style Verkle Tree 的节点数据结构。
//
// 每个 Verkle 节点：
//   - 有 Width（默认 256）个子节点槽
//   - 通过 Poseidon2 Merkle Tree 承诺所有子节点
//   - 通过 FRI 证明多项式低度性
package verkle

import (
	"sync"

	"github.com/stark-verkle/field"
	"github.com/stark-verkle/hash"
	"github.com/stark-verkle/hash/poseidon2"
)

// NodeType 节点类型
type NodeType uint8

const (
	// NodeTypeLeaf 叶子节点（存储实际值）
	NodeTypeLeaf NodeType = iota
	// NodeTypeInternal 内部节点（存储子节点）
	NodeTypeInternal
	// NodeTypeEmpty 空节点（未初始化）
	NodeTypeEmpty
)

// Node 表示 Verkle Tree 中的一个节点
// 使用读写锁保证并发安全
type Node struct {
	mu sync.RWMutex

	// nodeType 节点类型
	nodeType NodeType

	// width 每个节点的分支因子（子节点数，默认 256）
	width int

	// children 子节点列表（内部节点）
	// children[i] 是第 i 个子节点（可以是 Leaf 或 Internal）
	children []*Node

	// childHashes 子节点的哈希值（承诺）
	// 长度 = width，childHashes[i] 是 children[i].Hash() 的 Poseidon2 摘要
	childHashes []hash.FieldDigest

	// hash 当前节点的承诺哈希（Merkle Root）
	// 仅在 committed == true 时有效
	nodeHash hash.FieldDigest

	// committed 是否已执行 Commit（哈希是否已计算）
	committed bool

	// dirty 自上次 Commit 后是否被修改
	dirty bool

	// leafValue 叶子节点存储的值（仅当 nodeType == NodeTypeLeaf）
	leafValue [32]byte

	// leafKey 叶子节点对应的键（路径）
	leafKey []byte

	// vectorCommitment 当前节点子向量的 Merkle Tree（用于 FRI 证明生成）
	vectorCommitment *hash.VectorCommitment

	// hasher 使用的哈希函数
	hasher hash.Hasher

	// fieldElements 子节点哈希转换为域元素的缓存（用于 RS 编码）
	fieldElements []field.Element
}

// newNode 创建一个新的内部节点
func newNode(width int, hasher hash.Hasher) *Node {
	if hasher == nil {
		hasher = hash.DefaultHasher()
	}
	n := &Node{
		nodeType:    NodeTypeInternal,
		width:       width,
		children:    make([]*Node, width),
		childHashes: make([]hash.FieldDigest, width),
		dirty:       true,
		hasher:      hasher,
	}
	return n
}

// newLeafNode 创建一个新的叶子节点
func newLeafNode(key []byte, value [32]byte, hasher hash.Hasher) *Node {
	if hasher == nil {
		hasher = hash.DefaultHasher()
	}
	n := &Node{
		nodeType:  NodeTypeLeaf,
		hasher:    hasher,
		leafKey:   key,
		leafValue: value,
		dirty:     true,
	}
	return n
}

// Type 返回节点类型
func (n *Node) Type() NodeType {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.nodeType
}

// Hash 返回节点的承诺哈希（Poseidon2 Merkle Root）
// 若节点未提交，返回零值
func (n *Node) Hash() hash.FieldDigest {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.nodeHash
}

// HashBytes 返回节点承诺哈希的字节表示（32 字节）
func (n *Node) HashBytes() [32]byte {
	h := n.Hash()
	return n.hasher.FieldDigestToBytes(h)
}

// SetChild 设置第 i 个子节点
func (n *Node) SetChild(i int, child *Node) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if i < 0 || i >= n.width {
		return
	}
	n.children[i] = child
	n.dirty = true
	n.committed = false
}

// SetChildHash 直接设置第 i 个子节点的哈希（用于轻量级节点）
func (n *Node) SetChildHash(i int, h hash.FieldDigest) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if i < 0 || i >= n.width {
		return
	}
	n.childHashes[i] = h
	n.dirty = true
	n.committed = false
}

// GetChild 获取第 i 个子节点
func (n *Node) GetChild(i int) *Node {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if i < 0 || i >= n.width {
		return nil
	}
	return n.children[i]
}

// GetChildHash 获取第 i 个子节点的哈希
func (n *Node) GetChildHash(i int) hash.FieldDigest {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if i < 0 || i >= n.width {
		return hash.FieldDigest{}
	}
	return n.childHashes[i]
}

// Commit 计算并缓存节点的承诺哈希
// 对于内部节点：收集所有子节点哈希并构建 Poseidon2 Merkle Tree
// 对于叶子节点：对 (key, value) 对哈希
// 若节点未被修改（!dirty），直接返回缓存的哈希
func (n *Node) Commit() hash.FieldDigest {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.committed && !n.dirty {
		return n.nodeHash
	}

	switch n.nodeType {
	case NodeTypeLeaf:
		n.nodeHash = n.commitLeaf()
	case NodeTypeInternal:
		n.nodeHash = n.commitInternal()
	case NodeTypeEmpty:
		n.nodeHash = hash.FieldDigest{}
	}

	n.committed = true
	n.dirty = false
	return n.nodeHash
}

// commitLeaf 计算叶子节点的哈希
func (n *Node) commitLeaf() hash.FieldDigest {
	// 对 (key || value) 执行 Poseidon2 哈希
	data := make([]byte, len(n.leafKey)+32)
	copy(data, n.leafKey)
	copy(data[len(n.leafKey):], n.leafValue[:])
	digest := poseidon2.HashBytes(data)
	return n.hasher.HashFields(digest[:])
}

// commitInternal 计算内部节点的哈希
// 先递归 Commit 所有子节点，收集哈希，构建 Merkle Tree，返回根哈希
func (n *Node) commitInternal() hash.FieldDigest {
	// 收集子节点哈希
	digests := make([]hash.FieldDigest, n.width)
	fieldElems := make([]field.Element, n.width)

	for i := 0; i < n.width; i++ {
		var dig hash.FieldDigest
		if n.children[i] != nil {
			// 递归 commit 子节点（注意：此处调用者已持有锁，子节点递归无冲突）
			dig = n.children[i].Commit()
		} else {
			dig = n.childHashes[i]
		}
		digests[i] = dig
		n.childHashes[i] = dig
		// 将整个摘要（8个域元素）经 Poseidon2 归约为单个域元素（用于 RS 编码）
		// 使用完整摘要哈希而非 dig[0]，确保绑定完整 ChildHash 而非只绑定第一个元素
		reduced := n.hasher.HashFields(dig[:])
		fieldElems[i] = reduced[0]
	}

	// 构建 VectorCommitment（Poseidon2 Merkle Tree）
	n.vectorCommitment = hash.NewVectorCommitmentFromDigests(digests, n.hasher)
	n.fieldElements = fieldElems

	return n.vectorCommitment.Root()
}

// IsLeaf 判断是否是叶子节点
func (n *Node) IsLeaf() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.nodeType == NodeTypeLeaf
}

// IsDirty 判断是否需要重新提交
func (n *Node) IsDirty() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.dirty
}

// MarkDirty 标记节点为脏（需要在下次 Commit 时重新计算哈希）
// 父节点调用此方法向上传播 dirty 状态
func (n *Node) MarkDirty() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.dirty = true
	n.committed = false
}

// LeafValue 返回叶子节点的值
func (n *Node) LeafValue() [32]byte {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.leafValue
}

// SetLeafValue 更新叶子节点的值
func (n *Node) SetLeafValue(value [32]byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.leafValue = value
	n.dirty = true
	n.committed = false
}

// FieldElements 返回子节点哈希的域元素缓存（用于 RS 编码）
// 必须先调用 Commit()
func (n *Node) FieldElements() []field.Element {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.fieldElements
}

// VectorCommitment 返回节点的向量承诺（Merkle Tree）
// 必须先调用 Commit()
func (n *Node) VectorCommitment() *hash.VectorCommitment {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.vectorCommitment
}
