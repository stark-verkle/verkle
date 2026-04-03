// Package fri - fri_test.go 针对 FRI 证明验证器的单元测试和负例测试。
//
// 覆盖范围：
//   - 合法 proof 验证通过
//   - 各类伪造/篡改 proof 被拒绝：
//   - FinalPoly 换成高度多项式
//   - 篡改某轮 ValueA/ValueB（破坏折叠关系）
//   - 篡改 MerkleRoot（使路径验证失败）
//   - 将 FoldedProof 置 nil（非最后轮）
//   - QueryProof 的 IndexA 偏移（query position mismatch）
//   - 截短 FinalPoly 长度为 0（空多项式应通过，度数约束满足）
//   - FinalPoly 比 FinalPolyDegree+1 长（超度拒绝）
package fri

import (
	"testing"

	"github.com/stark-verkle/field"
	"github.com/stark-verkle/hash"
	"github.com/stark-verkle/rs"
)

// defaultTestParams 使用较小的 Width=16, Rate=4 加速测试
// codeword=64 → log2=6, FinalPolyDegree=1 → finalLen=2 → expectedRounds=6-1=5
func defaultTestParams() *Params {
	return &Params{
		Width:           16,
		Rate:            4,
		FRIRounds:       5,
		QueriesPerRound: 2,
		FinalPolyDegree: 1,
	}
}

// generateTestProof 生成一个合法的 FRI 证明，使用随机低度多项式作为输入
func generateTestProof(t *testing.T, params *Params) (*Proof, *Transcript) {
	t.Helper()
	hasher := hash.DefaultHasher()
	field.PrecomputeRootsOfUnity()

	// 创建合法 RS codeword（低度多项式的编码）
	encoder := rs.NewEncoder(params.Width, params.Rate)
	evaluations := make([]field.Element, params.Width)
	for i := range evaluations {
		evaluations[i] = field.NewElement(uint32(i + 1))
	}
	codeword, err := encoder.Encode(evaluations)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	prover := NewProver(params, hasher)
	transcript := NewTranscript([]byte("test-fri"))
	proof, err := prover.Prove(codeword, transcript)
	if err != nil {
		t.Fatalf("Prove failed: %v", err)
	}
	return proof, NewTranscript([]byte("test-fri"))
}

func TestFRI_ValidProofAccepted(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)

	verifier := NewVerifier(params, hash.DefaultHasher())
	if !verifier.Verify(proof, transcript) {
		t.Fatal("valid FRI proof was rejected")
	}
}

func TestFRI_NilProofRejected(t *testing.T) {
	params := defaultTestParams()
	verifier := NewVerifier(params, hash.DefaultHasher())
	transcript := NewTranscript([]byte("test-fri"))
	if verifier.Verify(nil, transcript) {
		t.Fatal("nil proof was accepted")
	}
}

// TestFRI_WrongRoundCount 截掉最后一轮，轮数不足被拒
func TestFRI_WrongRoundCount(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)

	tampered := *proof
	tampered.Rounds = proof.Rounds[:len(proof.Rounds)-1]

	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(&tampered, transcript) {
		t.Fatal("proof with wrong round count was accepted")
	}
}

// TestFRI_TamperedValueA 篡改第一轮第一个查询的 ValueA，破坏折叠关系
func TestFRI_TamperedValueA(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)

	// 深拷贝 proof 并篡改
	tampered := deepCopyProof(proof)
	orig := tampered.Rounds[0].Queries[0].ValueA
	flipped := field.NewElement(orig.ToUint32() ^ 0xDEAD_BEEF)
	tampered.Rounds[0].Queries[0].ValueA = flipped

	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(tampered, transcript) {
		t.Fatal("proof with tampered ValueA was accepted — folding relation check missing")
	}
}

// TestFRI_TamperedValueB 篡改第一轮第一个查询的 ValueB，破坏折叠关系
func TestFRI_TamperedValueB(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)

	tampered := deepCopyProof(proof)
	orig := tampered.Rounds[0].Queries[0].ValueB
	flipped := field.NewElement(orig.ToUint32() ^ 0x1234_5678)
	tampered.Rounds[0].Queries[0].ValueB = flipped

	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(tampered, transcript) {
		t.Fatal("proof with tampered ValueB was accepted — folding relation check missing")
	}
}

// TestFRI_TamperedFoldedValue 篡改 FoldedValue（非最后轮），中间链断裂应被拒
func TestFRI_TamperedFoldedValue(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)
	if len(proof.Rounds) < 2 {
		t.Skip("need at least 2 rounds for this test")
	}

	tampered := deepCopyProof(proof)
	orig := tampered.Rounds[0].Queries[0].FoldedValue
	flipped := field.NewElement(orig.ToUint32() ^ 0xABCD_EF01)
	tampered.Rounds[0].Queries[0].FoldedValue = flipped

	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(tampered, transcript) {
		t.Fatal("proof with tampered FoldedValue was accepted — inter-round binding check missing")
	}
}

// TestFRI_NilFoldedProofInMiddleRound 将非最后轮的 FoldedProof 置 nil，应被拒绝
func TestFRI_NilFoldedProofInMiddleRound(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)
	if len(proof.Rounds) < 2 {
		t.Skip("need at least 2 rounds")
	}

	tampered := deepCopyProof(proof)
	tampered.Rounds[0].Queries[0].FoldedProof = nil

	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(tampered, transcript) {
		t.Fatal("proof with nil FoldedProof in non-last round was accepted")
	}
}

// TestFRI_TamperedMerkleRoot 篡改某轮的 MerkleRoot，Fiat-Shamir 重放时挑战点偏移应导致失败
func TestFRI_TamperedMerkleRoot(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)

	tampered := deepCopyProof(proof)
	tampered.Rounds[0].MerkleRoot[0] = field.NewElement(
		tampered.Rounds[0].MerkleRoot[0].ToUint32() ^ 0x1,
	)

	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(tampered, transcript) {
		t.Fatal("proof with tampered MerkleRoot was accepted")
	}
}

// TestFRI_HighDegreeFinalPoly 用高度多项式（长度 > FinalPolyDegree+1）作为 FinalPoly
func TestFRI_HighDegreeFinalPoly(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)

	tampered := deepCopyProof(proof)
	// 添加额外系数，使 len(FinalPoly) > FinalPolyDegree+1
	extra := make([]field.Element, len(proof.FinalPoly)+1)
	copy(extra, proof.FinalPoly)
	extra[len(extra)-1] = field.NewElement(42)
	tampered.FinalPoly = extra

	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(tampered, transcript) {
		t.Fatal("high-degree FinalPoly was accepted — degree check missing")
	}
}

// TestFRI_EmptyFinalPolyAccepted 空 FinalPoly（常数0多项式）应该通过度数检查
// len([]) = 0 <= FinalPolyDegree+1=2，验证器只检查 len <= FinalPolyDegree+1
// 但折叠关系验证仍会用 EvalPoly 计算期望值，所以0多项式需要和最后一轮query结果一致才能通过
func TestFRI_EmptyFinalPolyRejectedWhenMismatch(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)

	tampered := deepCopyProof(proof)
	tampered.FinalPoly = nil // 全零多项式

	verifier := NewVerifier(params, hash.DefaultHasher())
	// 原始 FoldedValue 不为0，nil FinalPoly（=0多项式）应导致 FoldedValue!=EvalPoly(nil,x) 失败
	if verifier.Verify(tampered, transcript) {
		t.Fatal("nil FinalPoly accepted even though it mismatches the last round's folded values")
	}
}

// TestFRI_TamperedInitialMerkleRoot 篡改 InitialMerkleRoot，Fiat-Shamir 偏移导致全轮失败
func TestFRI_TamperedInitialMerkleRoot(t *testing.T) {
	params := defaultTestParams()
	proof, transcript := generateTestProof(t, params)

	tampered := deepCopyProof(proof)
	tampered.InitialMerkleRoot[0] = field.NewElement(
		tampered.InitialMerkleRoot[0].ToUint32() ^ 0xFFFF,
	)
	// 同步修改第 0 轮的 MerkleRoot 使 round[0] check 通过，但 Fiat-Shamir 重放将偏移
	tampered.Rounds[0].MerkleRoot = tampered.InitialMerkleRoot

	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(tampered, transcript) {
		t.Fatal("tampered InitialMerkleRoot was accepted")
	}
}

// TestFRI_DifferentTranscriptRejected 使用不同标签的 transcript 验证，挑战不匹配应失败
func TestFRI_DifferentTranscriptRejected(t *testing.T) {
	params := defaultTestParams()
	proof, _ := generateTestProof(t, params)

	wrongTranscript := NewTranscript([]byte("wrong-label"))
	verifier := NewVerifier(params, hash.DefaultHasher())
	if verifier.Verify(proof, wrongTranscript) {
		t.Fatal("proof verified with wrong transcript label — Fiat-Shamir binding is broken")
	}
}

// deepCopyProof 对 Proof 做深拷贝，避免测试间互相污染
func deepCopyProof(p *Proof) *Proof {
	out := &Proof{
		InitialMerkleRoot: p.InitialMerkleRoot,
	}
	out.FinalPoly = make([]field.Element, len(p.FinalPoly))
	copy(out.FinalPoly, p.FinalPoly)

	out.Rounds = make([]RoundProof, len(p.Rounds))
	for i, rp := range p.Rounds {
		newRp := RoundProof{
			MerkleRoot: rp.MerkleRoot,
			Queries:    make([]QueryProof, len(rp.Queries)),
		}
		copy(newRp.Queries, rp.Queries)
		out.Rounds[i] = newRp
	}
	return out
}
