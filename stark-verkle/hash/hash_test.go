// Package hash - hash_test.go hash 包独立单元测试。
//
// 覆盖范围：
//   - Poseidon2Hasher 和 SHA3Hasher 的 HashFields 确定性
//   - Hash2 交换律不成立（非交换哈希）
//   - FieldDigest ↔ Digest 字节往返
//   - 两种后端对相同输入给出不同结果（后端不可互换）
//   - Merkle Tree 构建与根哈希确定性
//   - Merkle 路径生成与验证（正例 + 负例）
//   - 篡改叶子值导致 VerifyProof 返回 false
//   - 单叶子树、2 叶子树、非 2 的幂叶子数（内部填充）
//   - 空输入哈希不 panic
package hash

import (
	"testing"

	"github.com/stark-verkle/field"
)

// --- 辅助函数 ---

func elem(v uint32) field.Element { return field.NewElement(v) }

func digest8(vals ...uint32) FieldDigest {
	var d FieldDigest
	for i, v := range vals {
		if i >= 8 {
			break
		}
		d[i] = elem(v)
	}
	return d
}

// --- HashFields 确定性 ---

func TestHashFields_Poseidon2_Deterministic(t *testing.T) {
	h := NewPoseidon2Hasher()
	in := []field.Element{elem(1), elem(2), elem(3)}
	d1 := h.HashFields(in)
	d2 := h.HashFields(in)
	for i := range d1 {
		if !d1[i].Equal(d2[i]) {
			t.Fatalf("Poseidon2 HashFields not deterministic at index %d", i)
		}
	}
}

func TestHashFields_SHA3_Deterministic(t *testing.T) {
	h := NewSHA3Hasher()
	in := []field.Element{elem(10), elem(20)}
	d1 := h.HashFields(in)
	d2 := h.HashFields(in)
	for i := range d1 {
		if !d1[i].Equal(d2[i]) {
			t.Fatalf("SHA3 HashFields not deterministic at index %d", i)
		}
	}
}

func TestHashFields_EmptyInput_NoPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("HashFields(empty) panicked: %v", r)
		}
	}()
	NewPoseidon2Hasher().HashFields(nil)
	NewSHA3Hasher().HashFields(nil)
}

func TestHashFields_DifferentInput_DifferentOutput(t *testing.T) {
	h := NewPoseidon2Hasher()
	d1 := h.HashFields([]field.Element{elem(1)})
	d2 := h.HashFields([]field.Element{elem(2)})
	same := true
	for i := range d1 {
		if !d1[i].Equal(d2[i]) {
			same = false
			break
		}
	}
	if same {
		t.Fatal("HashFields: different inputs produced same digest")
	}
}

// --- Hash2 非交换性 ---

func TestHash2_NotCommutative(t *testing.T) {
	h := NewPoseidon2Hasher()
	left := digest8(1, 2, 3, 4, 5, 6, 7, 8)
	right := digest8(9, 10, 11, 12, 13, 14, 15, 16)
	ab := h.Hash2(left, right)
	ba := h.Hash2(right, left)
	// Hash2 应该是非交换的（左/右子树顺序有意义）
	allEqual := true
	for i := range ab {
		if !ab[i].Equal(ba[i]) {
			allEqual = false
			break
		}
	}
	if allEqual {
		t.Fatal("Hash2 is commutative — left/right ordering is not enforced")
	}
}

func TestHash2_SameInputs_Deterministic(t *testing.T) {
	h := NewPoseidon2Hasher()
	left := digest8(100, 200, 300, 0, 0, 0, 0, 0)
	right := digest8(400, 500, 600, 0, 0, 0, 0, 0)
	r1 := h.Hash2(left, right)
	r2 := h.Hash2(left, right)
	for i := range r1 {
		if !r1[i].Equal(r2[i]) {
			t.Fatalf("Hash2 not deterministic at index %d", i)
		}
	}
}

// --- FieldDigest ↔ Digest 往返 ---

func TestFieldDigestToBytes_Roundtrip(t *testing.T) {
	h := NewPoseidon2Hasher()
	fd := digest8(1, 2, 3, 4, 5, 6, 7, 8)
	d := h.FieldDigestToBytes(fd)
	fd2 := h.BytesToFieldDigest(d)
	for i := range fd {
		if !fd[i].Equal(fd2[i]) {
			t.Fatalf("FieldDigest→Bytes→FieldDigest roundtrip failed at index %d: got %v, want %v",
				i, fd2[i], fd[i])
		}
	}
}

func TestBytesToFieldDigest_Roundtrip_SHA3(t *testing.T) {
	h := NewSHA3Hasher()
	original := h.HashFields([]field.Element{elem(42), elem(1337)})
	d := h.FieldDigestToBytes(original)
	recovered := h.BytesToFieldDigest(d)
	for i := range original {
		if !original[i].Equal(recovered[i]) {
			t.Fatalf("SHA3 roundtrip failed at index %d", i)
		}
	}
}

// --- 两种后端输出不同 ---

func TestTwoBackends_GiveDifferentOutputs(t *testing.T) {
	p2 := NewPoseidon2Hasher()
	sha3 := NewSHA3Hasher()
	in := []field.Element{elem(1), elem(2), elem(3), elem(4)}
	dp2 := p2.HashFields(in)
	dsha3 := sha3.HashFields(in)
	allEqual := true
	for i := range dp2 {
		if !dp2[i].Equal(dsha3[i]) {
			allEqual = false
			break
		}
	}
	if allEqual {
		t.Fatal("Poseidon2 and SHA3 produced identical digests — backends may be aliased")
	}
}

// --- Merkle Tree 基础属性 ---

func TestMerkleTree_SingleLeaf(t *testing.T) {
	h := DefaultHasher()
	leaf := h.HashFields([]field.Element{elem(42)})
	tree := NewMerkleTree([]FieldDigest{leaf}, h)

	root := tree.Root()
	// 单叶子树：根应该是叶子经过内部哈希后的值，不为零
	zero := FieldDigest{}
	allZero := true
	for i := range root {
		if !root[i].Equal(zero[i]) {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("Merkle tree root is zero for single leaf — tree not built")
	}
}

func TestMerkleTree_RootDeterministic(t *testing.T) {
	h := DefaultHasher()
	leaves := []FieldDigest{
		h.HashFields([]field.Element{elem(1)}),
		h.HashFields([]field.Element{elem(2)}),
		h.HashFields([]field.Element{elem(3)}),
		h.HashFields([]field.Element{elem(4)}),
	}
	r1 := NewMerkleTree(leaves, h).Root()
	r2 := NewMerkleTree(leaves, h).Root()
	for i := range r1 {
		if !r1[i].Equal(r2[i]) {
			t.Fatal("Merkle tree root is not deterministic for same leaves")
		}
	}
}

func TestMerkleTree_DifferentLeaves_DifferentRoot(t *testing.T) {
	h := DefaultHasher()
	leaves1 := []FieldDigest{
		h.HashFields([]field.Element{elem(10)}),
		h.HashFields([]field.Element{elem(20)}),
	}
	leaves2 := []FieldDigest{
		h.HashFields([]field.Element{elem(10)}),
		h.HashFields([]field.Element{elem(99)}), // 改变第二个叶子
	}
	r1 := NewMerkleTree(leaves1, h).Root()
	r2 := NewMerkleTree(leaves2, h).Root()
	allEqual := true
	for i := range r1 {
		if !r1[i].Equal(r2[i]) {
			allEqual = false
			break
		}
	}
	if allEqual {
		t.Fatal("Different leaves produced same Merkle root")
	}
}

func TestMerkleTree_NonPowerOfTwoLeaves(t *testing.T) {
	// 5 个叶子：内部应填充到 8，不应 panic
	h := DefaultHasher()
	leaves := make([]FieldDigest, 5)
	for i := range leaves {
		leaves[i] = h.HashFields([]field.Element{elem(uint32(i + 1))})
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("NewMerkleTree with non-power-of-two leaves panicked: %v", r)
		}
	}()
	tree := NewMerkleTree(leaves, h)
	if tree.Len() < 8 {
		t.Fatalf("expected padded tree size >= 8, got %d", tree.Len())
	}
}

// --- Merkle 路径验证 ---

func TestMerkleProof_ValidPath_AllLeaves(t *testing.T) {
	h := DefaultHasher()
	n := 8
	leaves := make([]FieldDigest, n)
	for i := range leaves {
		leaves[i] = h.HashFields([]field.Element{elem(uint32(i + 1))})
	}
	tree := NewMerkleTree(leaves, h)
	root := tree.Root()

	for i := 0; i < n; i++ {
		proof := tree.GetProof(i)
		if proof == nil {
			t.Fatalf("GetProof(%d) returned nil", i)
		}
		if !VerifyProof(root, leaves[i], proof, h) {
			t.Fatalf("VerifyProof failed for leaf %d", i)
		}
	}
}

func TestMerkleProof_TamperedLeaf_Rejected(t *testing.T) {
	h := DefaultHasher()
	leaves := []FieldDigest{
		h.HashFields([]field.Element{elem(1)}),
		h.HashFields([]field.Element{elem(2)}),
		h.HashFields([]field.Element{elem(3)}),
		h.HashFields([]field.Element{elem(4)}),
	}
	tree := NewMerkleTree(leaves, h)
	root := tree.Root()

	// 用正确路径但错误的 leafHash
	proof := tree.GetProof(0)
	fakeLeaf := h.HashFields([]field.Element{elem(999)})
	if VerifyProof(root, fakeLeaf, proof, h) {
		t.Fatal("VerifyProof accepted tampered leaf hash")
	}
}

func TestMerkleProof_NilProof_Rejected(t *testing.T) {
	h := DefaultHasher()
	leaves := []FieldDigest{h.HashFields([]field.Element{elem(1)}), h.HashFields([]field.Element{elem(2)})}
	tree := NewMerkleTree(leaves, h)
	root := tree.Root()
	if VerifyProof(root, leaves[0], nil, h) {
		t.Fatal("VerifyProof accepted nil proof")
	}
}

func TestMerkleProof_WrongRoot_Rejected(t *testing.T) {
	h := DefaultHasher()
	leaves := []FieldDigest{
		h.HashFields([]field.Element{elem(1)}),
		h.HashFields([]field.Element{elem(2)}),
	}
	tree := NewMerkleTree(leaves, h)
	proof := tree.GetProof(0)

	// 伪造根
	fakeRoot := h.HashFields([]field.Element{elem(0xDEAD)})
	if VerifyProof(fakeRoot, leaves[0], proof, h) {
		t.Fatal("VerifyProof accepted wrong root")
	}
}

func TestMerkleProof_WrongSibling_Rejected(t *testing.T) {
	h := DefaultHasher()
	leaves := []FieldDigest{
		h.HashFields([]field.Element{elem(10)}),
		h.HashFields([]field.Element{elem(20)}),
		h.HashFields([]field.Element{elem(30)}),
		h.HashFields([]field.Element{elem(40)}),
	}
	tree := NewMerkleTree(leaves, h)
	root := tree.Root()
	proof := tree.GetProof(0)

	// 篡改证明路径中的一个兄弟节点
	tampered := *proof
	sib := make([]FieldDigest, len(proof.Siblings))
	copy(sib, proof.Siblings)
	sib[0] = h.HashFields([]field.Element{elem(0xFFFF)}) // 替换第一个兄弟
	tampered.Siblings = sib

	if VerifyProof(root, leaves[0], &tampered, h) {
		t.Fatal("VerifyProof accepted proof with tampered sibling")
	}
}

func TestMerkleProof_LeafIndexOutOfRange_ReturnsNil(t *testing.T) {
	h := DefaultHasher()
	leaves := []FieldDigest{h.HashFields([]field.Element{elem(1)}), h.HashFields([]field.Element{elem(2)})}
	tree := NewMerkleTree(leaves, h)
	if tree.GetProof(-1) != nil {
		t.Fatal("GetProof(-1) should return nil")
	}
	if tree.GetProof(tree.Len()) != nil {
		t.Fatalf("GetProof(%d) should return nil (out of range)", tree.Len())
	}
}

// --- VectorCommitment ---

func TestVectorCommitment_Deterministic(t *testing.T) {
	h := DefaultHasher()
	elems := make([]field.Element, 256)
	for i := range elems {
		elems[i] = elem(uint32(i + 1))
	}
	vc1 := NewVectorCommitment(elems, h)
	vc2 := NewVectorCommitment(elems, h)
	r1 := vc1.Root()
	r2 := vc2.Root()
	for i := range r1 {
		if !r1[i].Equal(r2[i]) {
			t.Fatal("VectorCommitment root not deterministic")
		}
	}
}

func TestVectorCommitment_DifferentInputs_DifferentRoot(t *testing.T) {
	h := DefaultHasher()
	elems1 := make([]field.Element, 256)
	elems2 := make([]field.Element, 256)
	for i := range elems1 {
		elems1[i] = elem(uint32(i + 1))
		elems2[i] = elem(uint32(i + 2)) // 每个都加1
	}
	r1 := NewVectorCommitment(elems1, h).Root()
	r2 := NewVectorCommitment(elems2, h).Root()
	allEqual := true
	for i := range r1 {
		if !r1[i].Equal(r2[i]) {
			allEqual = false
			break
		}
	}
	if allEqual {
		t.Fatal("VectorCommitment: different inputs produced same root")
	}
}
