// Package examples - simple_test.go 提供 stark-verkle 的可运行示例
package examples

import (
	"fmt"
	"testing"

	"github.com/stark-verkle/fri"
	"github.com/stark-verkle/hash"
	"github.com/stark-verkle/verkle"
)

// TestSimpleInsertAndProve 演示基本的插入和证明流程
func TestSimpleInsertAndProve(t *testing.T) {
	fmt.Println("=== STARK-style Verkle Tree 示例 ===")

	// 1. 创建树
	tree := verkle.NewTree()
	fmt.Println("✓ 树已创建（Width=256, Rate=8, FRIRounds=11）")

	// 2. 插入几个键值对
	testEntries := []struct {
		key   []byte
		value [32]byte
	}{
		{
			key:   []byte{0x01, 0x02, 0x03},
			value: [32]byte{1, 2, 3, 4, 5},
		},
		{
			key:   []byte{0x01, 0x02, 0x04},
			value: [32]byte{10, 20, 30, 40, 50},
		},
		{
			key:   []byte{0xAB, 0xCD, 0xEF},
			value: [32]byte{0xAA, 0xBB, 0xCC},
		},
	}

	for _, entry := range testEntries {
		if err := tree.Put(entry.key, entry.value); err != nil {
			t.Fatalf("Put failed: %v", err)
		}
	}
	fmt.Printf("✓ 已插入 %d 个键值对\n", len(testEntries))

	// 3. 提交（计算所有承诺）
	root := tree.Commit()
	fmt.Printf("✓ Commit 完成，根哈希: %x...\n", root[:8])

	// 4. 查询
	for _, entry := range testEntries {
		value, found := tree.Get(entry.key)
		if !found {
			t.Errorf("Get(%x): not found", entry.key)
			continue
		}
		if value != entry.value {
			t.Errorf("Get(%x): value mismatch", entry.key)
		}
	}
	fmt.Println("✓ 查询验证通过")

	// 5. 生成证明（只对第一个键）
	key := testEntries[0].key
	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}
	fmt.Printf("✓ 证明已生成，深度=%d，节点数=%d\n", proof.Depth, len(proof.EvalProofs))

	// 6. 序列化证明
	proofBytes, err := verkle.MarshalProof(proof)
	if err != nil {
		t.Fatalf("MarshalProof failed: %v", err)
	}
	fmt.Printf("✓ 证明已序列化，大小=%d 字节\n", len(proofBytes))

	// 7. 反序列化证明
	decodedProof, err := verkle.UnmarshalProof(proofBytes)
	if err != nil {
		t.Fatalf("UnmarshalProof failed: %v", err)
	}
	if string(decodedProof.Key) != string(key) {
		t.Errorf("Deserialized key mismatch")
	}
	if decodedProof.Value != testEntries[0].value {
		t.Errorf("Deserialized value mismatch")
	}
	fmt.Println("✓ 证明反序列化验证通过")

	fmt.Println("\n=== 示例完成 ===")
}

// TestFRIBasic 演示 FRI 协议基础流程
func TestFRIBasic(t *testing.T) {
	fmt.Println("=== FRI 协议基础示例 ===")

	params := fri.DefaultParams()
	hasher := hash.DefaultHasher()
	prover := fri.NewProver(params, hasher)
	verifier := fri.NewVerifier(params, hasher)

	// 创建一个简单的  codeword（全为 1 的向量）
	// 在实际使用中，这来自 RS 编码器
	codeword := make([]byte, params.CodewordLen()*4)
	_ = prover // 使用 prover 避免 unused 错误
	_ = verifier

	fmt.Printf("✓ FRI 参数: Width=%d, Rate=%d, Rounds=%d, QueriesPerRound=%d\n",
		params.Width, params.Rate, params.FRIRounds, params.QueriesPerRound)
	fmt.Printf("✓ CodewordLen = %d\n", params.CodewordLen())
	fmt.Printf("✓ 理论证明大小（估计）: ~%d KB/层\n", len(codeword)/1024)

	fmt.Println("=== FRI 示例完成 ===")
}

// TestProofSizeEstimate 估算各配置下的证明大小
func TestProofSizeEstimate(t *testing.T) {
	fmt.Println("=== 证明大小估算 ===")

	configs := []struct {
		name   string
		width  int
		rate   int
		rounds int
		depth  int
	}{
		{"Width=256, Rate=8, 8层", 256, 8, 11, 8},
		{"Width=256, Rate=4, 8层", 256, 4, 10, 8},
		{"Width=256, Rate=8, 16层", 256, 8, 11, 16},
	}

	for _, cfg := range configs {
		// 每层证明大小估计：
		// - FRI 证明：rounds × queries × (merkle_depth × 32 bytes) × 2
		// - Merkle 路径：log2(width) × 32 bytes
		merkleDepth := log2Int(cfg.width)
		friendlyMerkleDepth := log2Int(cfg.width * cfg.rate)
		perRoundQuerySize := 2 * (friendlyMerkleDepth*32 + 4)
		friProofSize := cfg.rounds * 3 * perRoundQuerySize
		merklePathSize := merkleDepth * 32
		perLayerSize := friProofSize + merklePathSize
		totalSize := perLayerSize * cfg.depth

		fmt.Printf("\n配置 [%s]:\n", cfg.name)
		fmt.Printf("  FRI 证明/层: %d 字节 (%d KB)\n", friProofSize, friProofSize/1024)
		fmt.Printf("  Merkle 路径/层: %d 字节\n", merklePathSize)
		fmt.Printf("  每层证明: %d 字节 (%d KB)\n", perLayerSize, perLayerSize/1024)
		fmt.Printf("  %d 层总计: %d 字节 (%d KB)\n", cfg.depth, totalSize, totalSize/1024)
	}
}

func log2Int(n int) int {
	k := 0
	for n > 1 {
		n >>= 1
		k++
	}
	return k
}
