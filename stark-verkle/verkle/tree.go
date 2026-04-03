// Package verkle - tree.go 实现 STARK-style Verkle Tree 的顶层逻辑。
//
// 核心功能：
//   - 支持 Get/Put 动态更新叶子值
//   - Commit() 生成所有节点的向量承诺（Poseidon2 Merkle Root）
//   - GetProof(key) 生成完整的 Verkle 路径证明（包含 FRI 低度性证明）
//   - VerifyProof(proof, root) 独立验证证明有效性
//
// 键路径映射：
//   - 每个键按字节切片处理，每个字节作为 path 的一个字节
//   - 每个字节 (0~255) 作为该层的子节点索引（Width=256）
//   - 支持最多 MaxTreeDepth 层（键长度限制）
package verkle

import (
	"sync"

	"github.com/stark-verkle/field"
	"github.com/stark-verkle/fri"
	"github.com/stark-verkle/hash"
	"github.com/stark-verkle/hash/poseidon2"
	"github.com/stark-verkle/rs"
)

// Tree STARK-style Verkle Tree
type Tree struct {
	mu sync.RWMutex

	// root 根节点
	root *Node

	// width 每个节点的子节点数量（分支因子，必须是 2 的幂）
	width int

	// bitsPerLevel log2(width)：每层从键中消耗的比特数
	// width=256 → bitsPerLevel=8；width=64 → bitsPerLevel=6
	bitsPerLevel int

	// maxDepth 最大树深（以层数计，不是键的字节数）
	maxDepth int

	// friParams FRI 协议参数
	friParams *fri.Params

	// hasher 哈希函数实例
	hasher hash.Hasher

	// committed 是否已提交（哈希是否已计算）
	committed bool
}

// NewTree 创建新的 Verkle Tree
// 使用默认参数（Width=256, Rate=8, FRIRounds=11, QueriesPerRound=3）
func NewTree() *Tree {
	return NewTreeWithParams(256, 16, fri.DefaultParams(), hash.DefaultHasher())
}

// NewTreeWithParams 使用自定义参数创建 Verkle Tree
//
// 约束：
//   - width 必须是 2 的幂
//   - friParams.Width 必须等于 width（否则证明生成的 codeword 长度与 FRI 期望不符）
//   - maxDepth 以层数计（每层消耗 log2(width) 个比特）
func NewTreeWithParams(width, maxDepth int, friParams *fri.Params, hasher hash.Hasher) *Tree {
	if hasher == nil {
		hasher = hash.DefaultHasher()
	}
	if width <= 0 || (width&(width-1)) != 0 {
		panic("stark-verkle: width must be a positive power of 2")
	}
	if friParams == nil {
		panic("stark-verkle: friParams must not be nil")
	}
	if friParams.Width != width {
		panic("stark-verkle: friParams.Width must equal width")
	}
	bitsPerLevel := log2Int(width)
	return &Tree{
		root:         newNode(width, hasher),
		width:        width,
		bitsPerLevel: bitsPerLevel,
		maxDepth:     maxDepth,
		friParams:    friParams,
		hasher:       hasher,
	}
}

// log2Int 返回 n 的以 2 为底的对数（n 必须是正整数的 2 的幂）
func log2Int(n int) int {
	k := 0
	for n > 1 {
		n >>= 1
		k++
	}
	return k
}

// keyChildIndex 从键字节序列中提取第 depth 层的子节点索引
// 按位切片：每层消耗 bitsPerLevel 个比特，从高位到低位
// 若键的比特不足以覆盖 depth+1 层，则返回 0（不会发生，调用方已验证键长度）
func keyChildIndex(key []byte, depth, bitsPerLevel int) int {
	bitOffset := depth * bitsPerLevel
	idx := 0
	for b := 0; b < bitsPerLevel; b++ {
		pos := bitOffset + b
		bytePos := pos / 8
		bitPos := 7 - (pos % 8) // 每字节高位优先
		if bytePos < len(key) {
			if (key[bytePos]>>uint(bitPos))&1 != 0 {
				idx |= 1 << uint(bitsPerLevel-1-b)
			}
		}
	}
	return idx
}

// keyLevels 返回键对应的路径层数（向上取整）
func keyLevels(key []byte, bitsPerLevel int) int {
	totalBits := len(key) * 8
	return (totalBits + bitsPerLevel - 1) / bitsPerLevel
}

// Put 插入或更新键值对
// 路径层数 = ceil(len(key)*8 / bitsPerLevel)，不能超过 maxDepth
func (t *Tree) Put(key []byte, value [32]byte) error {
	if len(key) == 0 {
		return ErrEmptyKey
	}
	levels := keyLevels(key, t.bitsPerLevel)
	if levels > t.maxDepth {
		return ErrKeyTooLong
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	err := t.insert(t.root, key, value, 0, levels)
	if err != nil {
		return err
	}
	t.committed = false
	return nil
}

// insert 递归插入（内部实现，调用者需持有锁）
// levels 是该键的总层数（由 keyLevels 确定）
func (t *Tree) insert(node *Node, key []byte, value [32]byte, depth, levels int) error {
	if depth == levels {
		return nil
	}

	idx := keyChildIndex(key, depth, t.bitsPerLevel)

	if depth == levels-1 {
		// 最后一层：在第 idx 个槽创建/更新叶子
		child := node.GetChild(idx)
		if child == nil || !child.IsLeaf() {
			child = newLeafNode(key, value, t.hasher)
			node.SetChild(idx, child)
		} else {
			child.SetLeafValue(value)
		}
		node.MarkDirty()
	} else {
		child := node.GetChild(idx)
		if child == nil {
			child = newNode(t.width, t.hasher)
			node.SetChild(idx, child)
		} else if child.IsLeaf() {
			return ErrKeyConflict
		}
		err := t.insert(child, key, value, depth+1, levels)
		if err != nil {
			return err
		}
		node.MarkDirty()
	}
	return nil
}

// Get 查询键对应的值
func (t *Tree) Get(key []byte) ([32]byte, bool) {
	if len(key) == 0 {
		return [32]byte{}, false
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	levels := keyLevels(key, t.bitsPerLevel)
	return t.lookup(t.root, key, 0, levels)
}

// lookup 递归查找（内部实现）
func (t *Tree) lookup(node *Node, key []byte, depth, levels int) ([32]byte, bool) {
	if depth == levels-1 {
		idx := keyChildIndex(key, depth, t.bitsPerLevel)
		child := node.GetChild(idx)
		if child == nil {
			return [32]byte{}, false
		}
		if child.IsLeaf() {
			return child.LeafValue(), true
		}
		return [32]byte{}, false
	}

	idx := keyChildIndex(key, depth, t.bitsPerLevel)
	child := node.GetChild(idx)
	if child == nil || child.IsLeaf() {
		return [32]byte{}, false
	}
	return t.lookup(child, key, depth+1, levels)
}

// Commit 计算所有节点的承诺哈希，返回根节点的 Merkle Root（32 字节）
// 幂等操作：若树未修改，多次调用结果一致
func (t *Tree) Commit() [32]byte {
	t.mu.Lock()
	defer t.mu.Unlock()

	root := t.root.Commit()
	t.committed = true
	return t.hasher.FieldDigestToBytes(root)
}

// Root 返回当前树的根哈希（必须先调用 Commit）
// 若未提交，返回零值
func (t *Tree) Root() [32]byte {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if !t.committed {
		return [32]byte{}
	}
	return t.hasher.FieldDigestToBytes(t.root.Hash())
}

// GetProof 为指定键生成完整的 Verkle 路径证明
// 必须先调用 Commit()
//
// 证明包含：
//  1. 路径上每层的向量承诺（Poseidon2 Merkle Root）
//  2. 每层的 Merkle 路径证明（子节点到根）
//  3. 每层的 FRI 低度性证明（等价于范围证明，证明该层向量有低次多项式结构）
func (t *Tree) GetProof(key []byte) (*VerkleProof, error) {
	if len(key) == 0 {
		return nil, ErrEmptyKey
	}
	levels := keyLevels(key, t.bitsPerLevel)
	if levels > t.maxDepth {
		return nil, ErrKeyTooLong
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	if !t.committed {
		return nil, ErrNotCommitted
	}

	// 获取叶子值
	value, found := t.lookup(t.root, key, 0, levels)
	if !found {
		return nil, ErrKeyNotFound
	}

	// 收集路径
	path, err := t.collectPath(t.root, key, 0, levels)
	if err != nil {
		return nil, err
	}

	depth := len(path)
	nodeCommitments := make([]NodeCommitment, depth)
	evalProofs := make([]NodeEvalProof, depth)

	// 为路径上每层生成证明
	prover := fri.NewProver(t.friParams, t.hasher)

	for i, step := range path {
		node := step.node
		childIdx := step.childIdx

		// 向量承诺
		vc := node.VectorCommitment()
		if vc == nil {
			return nil, ErrNotCommitted
		}
		nodeCommitments[i] = NodeCommitment{
			VectorRoot: vc.Root(),
		}

		// 生成 FRI 证明（先构建 codeword）
		fieldElems := node.FieldElements()
		encoder := newEncoder(t.width, t.friParams.Rate)
		codeword, err := encoder.Encode(fieldElems)
		if err != nil {
			return nil, err
		}

		// 用节点 root 作为 transcript label（确保唯一性）
		rootBytes := t.hasher.FieldDigestToBytes(vc.Root())
		transcript := fri.NewTranscript(rootBytes[:])

		// systematic 编码下 codeword[childIdx * Rate] = fieldElems[childIdx]
		// 因此 codeword Merkle 路径在该位置可直接绑定槽位与低度性证明
		codewordBindingIdx := childIdx * t.friParams.Rate
		friProof, codewordPath, err := prover.ProveEvaluation(codeword, codewordBindingIdx, transcript)
		if err != nil {
			return nil, err
		}

		// 从向量承诺 Merkle Tree 获取 childIdx 位置的路径（非 codeword tree）
		vcPath := vc.GetProof(childIdx)

		// codeword 树根 == FRIProof.InitialMerkleRoot
		nodeCommitments[i].CodewordRoot = friProof.InitialMerkleRoot

		evalProofs[i] = NodeEvalProof{
			ChildIndex:         childIdx,
			ChildHash:          node.GetChildHash(childIdx),
			VectorMerklePath:   vcPath,
			CodewordMerklePath: codewordPath,
			FRIProof:           friProof,
		}
	}

	return &VerkleProof{
		Key:             key,
		Value:           value,
		Depth:           depth,
		NodeCommitments: nodeCommitments,
		EvalProofs:      evalProofs,
	}, nil
}

// pathStep 路径上的一个节点步骤
type pathStep struct {
	node     *Node
	childIdx int
}

// collectPath 收集从根到叶子的路径（每层节点 + 子节点索引）
func (t *Tree) collectPath(node *Node, key []byte, depth, levels int) ([]pathStep, error) {
	if depth >= levels {
		return nil, nil
	}

	idx := keyChildIndex(key, depth, t.bitsPerLevel)
	child := node.GetChild(idx)

	step := pathStep{
		node:     node,
		childIdx: idx,
	}

	if depth == levels-1 {
		return []pathStep{step}, nil
	}

	if child == nil || child.IsLeaf() {
		return []pathStep{step}, nil
	}

	rest, err := t.collectPath(child, key, depth+1, levels)
	if err != nil {
		return nil, err
	}
	return append([]pathStep{step}, rest...), nil
}

// VerifyProof 验证 Verkle 路径证明
// root 是树的根哈希（32 字节），proof 是待验证的证明
// 返回 true 表示验证通过
func (t *Tree) VerifyProof(proof *VerkleProof, root [32]byte) bool {
	if proof == nil {
		return false
	}
	if proof.Depth == 0 {
		return false
	}
	if len(proof.NodeCommitments) != proof.Depth || len(proof.EvalProofs) != proof.Depth {
		return false
	}
	if len(proof.Key) == 0 {
		return false
	}

	// [检查 1] 根哈希与证明第一层一致
	treeRoot := proof.NodeCommitments[0].VectorRoot
	if t.hasher.FieldDigestToBytes(treeRoot) != root {
		return false
	}

	// [检查 2] 键路径索引与证明中的 ChildIndex 一致（使用 bit-slicing，支持任意 width）
	proofLevels := keyLevels(proof.Key, t.bitsPerLevel)
	if proofLevels != proof.Depth {
		return false
	}
	for i := 0; i < proof.Depth; i++ {
		if keyChildIndex(proof.Key, i, t.bitsPerLevel) != proof.EvalProofs[i].ChildIndex {
			return false
		}
	}

	// [检查 3] 叶子哈希绑定：最后一层的 ChildHash 必须等于 hash(key, value)
	expectedLeafHash := computeLeafHash(proof.Key, proof.Value, t.hasher)
	if proof.EvalProofs[proof.Depth-1].ChildHash != expectedLeafHash {
		return false
	}

	// [检查 4] 跨层哈希传递：EvalProofs[i].ChildHash == NodeCommitments[i+1].VectorRoot
	for i := 0; i < proof.Depth-1; i++ {
		if proof.EvalProofs[i].ChildHash != proof.NodeCommitments[i+1].VectorRoot {
			return false
		}
	}

	verifier := fri.NewVerifier(t.friParams, t.hasher)

	// [检查 5] 每层的向量 Merkle 路径 + FRI 低度性证明 + codeword 槽位绑定
	// FRIProof 和 CodewordMerklePath 是安全协议的强制组件，两者缺一不可；
	// 任何一层为 nil 都直接拒绝，防止攻击者通过置空关键字段绕过绑定检查。
	for i := 0; i < proof.Depth; i++ {
		commitment := proof.NodeCommitments[i]
		ep := proof.EvalProofs[i]

		// [强制] FRIProof 和 CodewordMerklePath 必须同时存在
		if ep.FRIProof == nil || ep.CodewordMerklePath == nil {
			return false
		}

		// [检查 5a] CodewordRoot 必须与 FRIProof 内嵌的 InitialMerkleRoot 一致
		// 防止 proof 对象里的 CodewordRoot 字段被任意篡改而不被检测到
		if commitment.CodewordRoot != ep.FRIProof.InitialMerkleRoot {
			return false
		}

		// [检查 5b] codeword 槽位绑定：
		// systematic 编码保证 codeword[childIdx * Rate] = fieldElems[childIdx]
		// 而 fieldElems[childIdx] = hasher.HashFields(ChildHash[:])[0]
		// 因此 codeword 树在 childIdx * Rate 处的叶子 = hasher.HashFields([fieldElem])
		// 验证 CodewordMerklePath 证明上述叶子存在于 CodewordRoot 中
		derivedFieldElem := t.hasher.HashFields(ep.ChildHash[:])[0]
		expectedCodewordLeaf := t.hasher.HashFields([]field.Element{derivedFieldElem})
		if !hash.VerifyProof(commitment.CodewordRoot, expectedCodewordLeaf, ep.CodewordMerklePath, t.hasher) {
			return false
		}

		// [检查 5c] ChildHash 属于 VectorRoot 的向量承诺 Merkle Tree
		// 叶子直接存储为 ChildHash（NewVectorCommitmentFromDigests 不做额外哈希）
		if !hash.VerifyProof(commitment.VectorRoot, ep.ChildHash, ep.VectorMerklePath, t.hasher) {
			return false
		}

		// [检查 5d] FRI 低度性证明（用相同的 Transcript 初始状态）
		rootBytes := t.hasher.FieldDigestToBytes(commitment.VectorRoot)
		transcript := fri.NewTranscript(rootBytes[:])
		if !verifier.Verify(ep.FRIProof, transcript) {
			return false
		}
	}

	return true
}

// computeLeafHash 计算叶子节点的承诺哈希（与 node.commitLeaf 逻辑一致）
func computeLeafHash(key []byte, value [32]byte, hasher hash.Hasher) hash.FieldDigest {
	data := make([]byte, len(key)+32)
	copy(data, key)
	copy(data[len(key):], value[:])
	digest := poseidon2.HashBytes(data)
	return hasher.HashFields(digest[:])
}

// newEncoder 创建 RS 编码器的辅助函数
func newEncoder(width, rate int) *rs.Encoder {
	return rs.NewEncoder(width, rate)
}

// 错误类型
var (
	ErrEmptyKey     = treeError("key must not be empty")
	ErrKeyTooLong   = treeError("key path exceeds maximum tree depth")
	ErrKeyConflict  = treeError("key path conflicts with existing leaf")
	ErrKeyNotFound  = treeError("key not found in tree")
	ErrNotCommitted = treeError("tree not committed, call Commit() first")
)

type treeError string

func (e treeError) Error() string { return "verkle: " + string(e) }

// unmarshalFieldElem 反序列化域元素（辅助函数，被 proof.go 使用）
func unmarshalFieldElem(b [4]byte) field.Element {
	return field.UnmarshalSlice(b[:])
}
