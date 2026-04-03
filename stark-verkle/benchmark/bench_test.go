// Package benchmark - bench_test.go 提供 stark-verkle 核心操作的基准测试
package benchmark

import (
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/stark-verkle/field"
	"github.com/stark-verkle/hash"
	"github.com/stark-verkle/hash/poseidon2"
	"github.com/stark-verkle/rs"
	"github.com/stark-verkle/verkle"
)

// BenchmarkVerkleTreeCommit 测试 Verkle Tree Commit 性能
func BenchmarkVerkleTreeCommit(b *testing.B) {
	for _, numKeys := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("keys=%d", numKeys), func(b *testing.B) {
			keys := generateKeys(numKeys, 3)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				tree := verkle.NewTree()
				for _, k := range keys {
					var v [32]byte
					_, _ = rand.Read(v[:])
					_ = tree.Put(k, v)
				}
				_ = tree.Commit()
			}
		})
	}
}

// BenchmarkVerkleGetProof 测试 GetProof 性能
func BenchmarkVerkleGetProof(b *testing.B) {
	tree := verkle.NewTree()
	numKeys := 100
	keys := generateKeys(numKeys, 3)
	for _, k := range keys {
		var v [32]byte
		_, _ = rand.Read(v[:])
		_ = tree.Put(k, v)
	}
	_ = tree.Commit()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := keys[i%numKeys]
		_, _ = tree.GetProof(k)
	}
}

// BenchmarkRSEncode 测试 Reed-Solomon 编码性能
func BenchmarkRSEncode(b *testing.B) {
	encoder := rs.NewEncoder(256, 8)
	input := make([]field.Element, 256)
	for i := range input {
		input[i] = field.NewElement(uint32(i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = encoder.Encode(input)
	}
}

// BenchmarkPoseidon2Hash 测试 Poseidon2 哈希性能
func BenchmarkPoseidon2Hash(b *testing.B) {
	input := make([]field.Element, poseidon2.StateWidth)
	for i := range input {
		input[i] = field.NewElement(uint32(i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = poseidon2.Hash(input)
	}
}

// BenchmarkPoseidon2Hash2 测试 Hash2（Merkle 节点哈希）性能
func BenchmarkPoseidon2Hash2(b *testing.B) {
	var left, right [poseidon2.DigestSize]field.Element
	for i := range left {
		left[i] = field.NewElement(uint32(i))
		right[i] = field.NewElement(uint32(i + 100))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = poseidon2.Hash2(left, right)
	}
}

// BenchmarkMerkleTree256 测试 256 叶子 Merkle Tree 构建性能
func BenchmarkMerkleTree256(b *testing.B) {
	hasher := hash.DefaultHasher()
	leaves := make([]hash.FieldDigest, 256)
	for i := range leaves {
		input := []field.Element{field.NewElement(uint32(i))}
		leaves[i] = hasher.HashFields(input)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = hash.NewMerkleTree(leaves, hasher)
	}
}

// BenchmarkNTT256 NTT 256 点
func BenchmarkNTT256(b *testing.B) {
	data := make([]field.Element, 256)
	for i := range data {
		data[i] = field.NewElement(uint32(i))
	}
	tmp := make([]field.Element, 256)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(tmp, data)
		field.NTT(tmp)
	}
}

// BenchmarkNTT2048 NTT 2048 点（RS 编码大小）
func BenchmarkNTT2048(b *testing.B) {
	data := make([]field.Element, 2048)
	for i := range data {
		data[i] = field.NewElement(uint32(i))
	}
	tmp := make([]field.Element, 2048)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(tmp, data)
		field.NTT(tmp)
	}
}

// TestProofSizeComparison 比较不同参数的证明大小
func TestProofSizeComparison(t *testing.T) {
	// 注：KZG 单层证明约 48 字节（G1 群元素）
	// STARK-style 单层证明约 18~25 KB
	t.Log("证明大小对比（理论值）：")
	t.Log("-----------------------------------------------")
	t.Log("方案            | 单层大小 | 8层总计  | 量子安全 ")
	t.Log("-----------------------------------------------")
	t.Log("KZG             | 48 B     | 384 B    | 否       ")
	t.Log("STARK-style FRI | ~20 KB   | ~160 KB  | 是       ")
	t.Log("Merkle 证明     | ~1 KB    | ~8 KB    | 是(仅hash)")
	t.Log("-----------------------------------------------")
}

// generateKeys 生成测试用键列表
func generateKeys(n, depth int) [][]byte {
	keys := make([][]byte, n)
	for i := range keys {
		k := make([]byte, depth)
		idx := i
		for j := depth - 1; j >= 0; j-- {
			k[j] = byte(idx % 256)
			idx /= 256
		}
		keys[i] = k
	}
	return keys
}
