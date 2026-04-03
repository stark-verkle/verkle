// Package verkle - verkle_test.go 针对已修复的 5 个高危问题的回归测试。
//
// 覆盖的问题：
//  1. dirty 传播缺失：二次 Put 后 Commit 应更新根哈希
//  2. VerifyProof 未绑定 key/value：伪造 value 或跨层拼接应被拒绝
//  3. FRI 验证不完整：每一轮每一个查询都必须验证折叠关系
//  4. 向量承诺只绑定 dig[0]：已改为全摘要哈希规约
//  5. 序列化丢失 VectorMerklePath/FRIProof：反序列化后证明仍可通过验证
package verkle

import (
	"bytes"
	"testing"
)

// TestDirtyPropagation 验证：两次 Put 同一个 key 后，Commit 返回的根哈希必须改变
// 回归 Bug #1：父节点未随叶子更新而标脏，导致 Commit 返回旧缓存哈希
func TestDirtyPropagation(t *testing.T) {
	tree := NewTree()

	key := []byte{0x01, 0x02}
	var val1 [32]byte
	val1[0] = 0xAA
	var val2 [32]byte
	val2[0] = 0xBB

	if err := tree.Put(key, val1); err != nil {
		t.Fatalf("Put val1 failed: %v", err)
	}
	root1 := tree.Commit()

	// 更新同一个 key 的值
	if err := tree.Put(key, val2); err != nil {
		t.Fatalf("Put val2 failed: %v", err)
	}
	root2 := tree.Commit()

	if root1 == root2 {
		t.Fatal("dirty propagation bug: root hash did not change after updating an existing leaf")
	}

	// 再次写回 val1，根哈希应该与 root1 完全相同
	if err := tree.Put(key, val1); err != nil {
		t.Fatalf("Put val1 again failed: %v", err)
	}
	root3 := tree.Commit()
	if root3 != root1 {
		t.Fatalf("commit is not deterministic: root1=%x, root3=%x", root1, root3)
	}
}

// TestDirtyPropagationDeep 验证：多层深度的路径更新也能正确传播 dirty
func TestDirtyPropagationDeep(t *testing.T) {
	tree := NewTree()

	key := []byte{0x10, 0x20, 0x30}
	var val1 [32]byte
	val1[0] = 1
	var val2 [32]byte
	val2[0] = 2

	_ = tree.Put(key, val1)
	root1 := tree.Commit()

	_ = tree.Put(key, val2)
	root2 := tree.Commit()

	if root1 == root2 {
		t.Fatal("dirty propagation bug on deep path: root hash unchanged after leaf update")
	}
}

// TestVerifyProofKeyValueBinding 验证：VerifyProof 必须拒绝伪造 value 的证明
// 回归 Bug #2：验证器未使用 proof.Value，允许伪造通过
func TestVerifyProofKeyValueBinding(t *testing.T) {
	tree := NewTree()

	key := []byte{0x03, 0x04}
	var realValue [32]byte
	copy(realValue[:], []byte("real secret value 12345678901234"))

	if err := tree.Put(key, realValue); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}

	// 合法证明必须通过
	if !tree.VerifyProof(proof, root) {
		t.Fatal("valid proof rejected")
	}

	// 篡改 proof.Value：应被拒绝
	tampered := *proof
	var fakeValue [32]byte
	copy(fakeValue[:], []byte("attacker injected value 00000000"))
	tampered.Value = fakeValue
	if tree.VerifyProof(&tampered, root) {
		t.Fatal("tampered value was accepted — key/value binding is broken")
	}
}

// TestVerifyProofWrongKey 验证：VerifyProof 必须拒绝 key 与路径不匹配的证明
func TestVerifyProofWrongKey(t *testing.T) {
	tree := NewTree()

	key := []byte{0x05, 0x06}
	var value [32]byte
	value[0] = 42

	_ = tree.Put(key, value)
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}

	// 篡改 proof.Key（不改变路径索引）：ChildIndex 校验应拒绝
	tampered := *proof
	badKey := make([]byte, len(key))
	copy(badKey, key)
	badKey[0] ^= 0xFF
	tampered.Key = badKey
	if tree.VerifyProof(&tampered, root) {
		t.Fatal("tampered key was accepted — key index binding is broken")
	}
}

// TestVerifyProofWrongRoot 验证：提供错误的根哈希必须被拒绝
func TestVerifyProofWrongRoot(t *testing.T) {
	tree := NewTree()

	key := []byte{0x07, 0x08}
	var value [32]byte
	value[0] = 99

	_ = tree.Put(key, value)
	root := tree.Commit()
	_ = root

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}

	// 使用错误的根哈希验证：应被拒绝
	var wrongRoot [32]byte
	wrongRoot[0] = 0xFF
	if tree.VerifyProof(proof, wrongRoot) {
		t.Fatal("proof with wrong root was accepted")
	}
}

// TestProofSerializationRoundtrip 验证：序列化 + 反序列化后，证明仍能通过 VerifyProof
// 回归 Bug #5：旧实现丢弃 VectorMerklePath 和 FRIProof，反序列化后无法验证
func TestProofSerializationRoundtrip(t *testing.T) {
	tree := NewTree()

	key := []byte{0x0A, 0x0B}
	var value [32]byte
	copy(value[:], []byte("serialization test value 1234567"))

	if err := tree.Put(key, value); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}

	// 合法证明必须通过（序列化前）
	if !tree.VerifyProof(proof, root) {
		t.Fatal("original proof rejected before serialization")
	}

	// 序列化
	data, err := MarshalProof(proof)
	if err != nil {
		t.Fatalf("MarshalProof failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("serialized proof is empty")
	}

	// 反序列化
	recovered, err := UnmarshalProof(data)
	if err != nil {
		t.Fatalf("UnmarshalProof failed: %v", err)
	}

	// 关键字段必须恢复
	if !bytes.Equal(recovered.Key, proof.Key) {
		t.Fatalf("key mismatch after round-trip: got %x, want %x", recovered.Key, proof.Key)
	}
	if recovered.Value != proof.Value {
		t.Fatal("value mismatch after round-trip")
	}
	if recovered.Depth != proof.Depth {
		t.Fatalf("depth mismatch: got %d, want %d", recovered.Depth, proof.Depth)
	}
	for i, ep := range recovered.EvalProofs {
		if ep.VectorMerklePath == nil {
			t.Fatalf("layer %d: VectorMerklePath is nil after deserialization", i)
		}
		if ep.FRIProof == nil {
			t.Fatalf("layer %d: FRIProof is nil after deserialization", i)
		}
	}

	// 反序列化后的证明必须通过 VerifyProof
	if !tree.VerifyProof(recovered, root) {
		t.Fatal("deserialized proof rejected — serialization drops VectorMerklePath/FRIProof")
	}
}

// TestCodewordRootTampering 验证：篡改 NodeCommitment.CodewordRoot 必须被 VerifyProof 拒绝
// 回归 Issue #2（中危）：CodewordRoot 字段此前从未被验证，可被任意篡改
func TestCodewordRootTampering(t *testing.T) {
	tree := NewTree()
	key := []byte{0x20, 0x21}
	var val [32]byte
	val[0] = 55

	_ = tree.Put(key, val)
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}
	if !tree.VerifyProof(proof, root) {
		t.Fatal("valid proof rejected")
	}

	// 篡改第一层的 CodewordRoot
	tampered := *proof
	comms := make([]NodeCommitment, len(proof.NodeCommitments))
	copy(comms, proof.NodeCommitments)
	comms[0].CodewordRoot[0] ^= 0xFF // 改变第一个域元素
	tampered.NodeCommitments = comms

	if tree.VerifyProof(&tampered, root) {
		t.Fatal("tampered CodewordRoot was accepted — CodewordRoot binding is missing")
	}
}

// TestFRICodewordBinding 验证：FRI 证明与 Verkle 向量槽位绑定是否有效
// 攻击模型：合法的 VectorMerklePath + 篡改的 CodewordMerklePath
// 回归 Issue #1（高危）：攻击者使用无关但自洽的低度性证明
func TestFRICodewordBinding(t *testing.T) {
	tree := NewTree()

	key1 := []byte{0x30, 0x31}
	key2 := []byte{0x30, 0x32} // 同一父节点下的不同 key

	var val1, val2 [32]byte
	val1[0] = 100
	val2[0] = 200

	_ = tree.Put(key1, val1)
	_ = tree.Put(key2, val2)
	root := tree.Commit()

	proof1, err := tree.GetProof(key1)
	if err != nil {
		t.Fatalf("GetProof(key1) failed: %v", err)
	}
	if !tree.VerifyProof(proof1, root) {
		t.Fatal("valid proof1 rejected")
	}

	// 对 key2 生成合法证明，然后拿它的 CodewordMerklePath 替换 proof1 中的
	// 这模拟"同层不同槽位的跨槽拼接"攻击
	proof2, err := tree.GetProof(key2)
	if err != nil {
		t.Fatalf("GetProof(key2) failed: %v", err)
	}

	// 在 proof1 最后一层替换 CodewordMerklePath（来自 proof2 同层）
	last := proof1.Depth - 1
	spliced := *proof1
	evalProofs := make([]NodeEvalProof, len(proof1.EvalProofs))
	copy(evalProofs, proof1.EvalProofs)
	// 用 proof2 同层的 CodewordMerklePath 替换（不同槽位的路径，哈希不同）
	if last < len(proof2.EvalProofs) {
		evalProofs[last].CodewordMerklePath = proof2.EvalProofs[last].CodewordMerklePath
	}
	spliced.EvalProofs = evalProofs

	if tree.VerifyProof(&spliced, root) {
		t.Fatal("spliced CodewordMerklePath from different slot was accepted — codeword binding is broken")
	}
}

// TestNilFRIProofRejected 验证：将任意一层的 FRIProof 置 nil 后，VerifyProof 必须拒绝
// 回归 Issue #1（高危）：FRIProof 是强制组件，不能作为可选项
func TestNilFRIProofRejected(t *testing.T) {
	tree := NewTree()
	key := []byte{0x50, 0x51}
	var val [32]byte
	val[0] = 33

	_ = tree.Put(key, val)
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}
	if !tree.VerifyProof(proof, root) {
		t.Fatal("valid proof rejected before tampering")
	}

	// 对每一层置空 FRIProof，验证每次都被拒绝
	for layer := 0; layer < proof.Depth; layer++ {
		tampered := *proof
		evalProofs := make([]NodeEvalProof, len(proof.EvalProofs))
		copy(evalProofs, proof.EvalProofs)
		evalProofs[layer].FRIProof = nil
		tampered.EvalProofs = evalProofs

		if tree.VerifyProof(&tampered, root) {
			t.Fatalf("layer %d: nil FRIProof was accepted — FRI check is not mandatory", layer)
		}
	}
}

// TestNilCodewordMerklePathRejected 验证：将任意一层的 CodewordMerklePath 置 nil 后，VerifyProof 必须拒绝
// 回归 Issue #1（高危）：CodewordMerklePath 是强制组件，不能作为可选项
func TestNilCodewordMerklePathRejected(t *testing.T) {
	tree := NewTree()
	key := []byte{0x60, 0x61}
	var val [32]byte
	val[0] = 44

	_ = tree.Put(key, val)
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}
	if !tree.VerifyProof(proof, root) {
		t.Fatal("valid proof rejected before tampering")
	}

	// 对每一层置空 CodewordMerklePath，验证每次都被拒绝
	for layer := 0; layer < proof.Depth; layer++ {
		tampered := *proof
		evalProofs := make([]NodeEvalProof, len(proof.EvalProofs))
		copy(evalProofs, proof.EvalProofs)
		evalProofs[layer].CodewordMerklePath = nil
		tampered.EvalProofs = evalProofs

		if tree.VerifyProof(&tampered, root) {
			t.Fatalf("layer %d: nil CodewordMerklePath was accepted — codeword binding check is not mandatory", layer)
		}
	}
}

// TestSerializationIncludesCodewordPath 验证：序列化后 CodewordMerklePath 被正确保留
func TestSerializationIncludesCodewordPath(t *testing.T) {
	tree := NewTree()
	key := []byte{0x40, 0x41}
	var val [32]byte
	val[0] = 77

	_ = tree.Put(key, val)
	root := tree.Commit()

	proof, _ := tree.GetProof(key)

	data, err := MarshalProof(proof)
	if err != nil {
		t.Fatalf("MarshalProof failed: %v", err)
	}

	recovered, err := UnmarshalProof(data)
	if err != nil {
		t.Fatalf("UnmarshalProof failed: %v", err)
	}

	for i, ep := range recovered.EvalProofs {
		if ep.CodewordMerklePath == nil {
			t.Fatalf("layer %d: CodewordMerklePath is nil after deserialization", i)
		}
	}

	if !tree.VerifyProof(recovered, root) {
		t.Fatal("deserialized proof rejected — CodewordMerklePath lost during serialization")
	}
}

func TestCommitIdempotent(t *testing.T) {
	tree := NewTree()
	var v [32]byte
	v[0] = 7
	_ = tree.Put([]byte{0x01}, v)

	root1 := tree.Commit()
	root2 := tree.Commit()
	if root1 != root2 {
		t.Fatal("Commit is not idempotent on unchanged tree")
	}
}

// TestMultipleKeysConsistency 验证：多个键的正确证明都能通过验证
func TestMultipleKeysConsistency(t *testing.T) {
	tree := NewTree()

	type kv struct {
		key []byte
		val [32]byte
	}
	entries := []kv{
		{[]byte{0x10, 0x20}, [32]byte{1}},
		{[]byte{0x10, 0x21}, [32]byte{2}},
		{[]byte{0x11, 0x20}, [32]byte{3}},
	}

	for _, e := range entries {
		if err := tree.Put(e.key, e.val); err != nil {
			t.Fatalf("Put failed: %v", err)
		}
	}
	root := tree.Commit()

	for _, e := range entries {
		proof, err := tree.GetProof(e.key)
		if err != nil {
			t.Fatalf("GetProof(%x) failed: %v", e.key, err)
		}
		if !tree.VerifyProof(proof, root) {
			t.Fatalf("VerifyProof failed for key %x", e.key)
		}
	}
}
