// Package fri - verifier.go 实现 FRI Verifier（证明验证器）。
//
// Verifier 的工作流程：
//  1. 重放 Fiat-Shamir（从 transcript 恢复所有随机挑战）
//  2. 对每轮验证：Merkle 路径正确性 + 折叠关系一致性
//  3. 验证最终多项式是否确实是低度多项式
//  4. 返回验证结果（bool）
package fri

import (
	"github.com/stark-verkle/field"
	"github.com/stark-verkle/hash"
	"github.com/stark-verkle/rs"
)

// Verifier FRI 证明验证器
type Verifier struct {
	params *Params
	hasher hash.Hasher
}

// NewVerifier 创建新的 FRI Verifier
func NewVerifier(params *Params, hasher hash.Hasher) *Verifier {
	if hasher == nil {
		hasher = hash.DefaultHasher()
	}
	return &Verifier{
		params: params,
		hasher: hasher,
	}
}

// Verify 验证 FRI 证明
//
// 参数：
//   - proof: 待验证的 FRI 证明
//   - transcript: Fiat-Shamir transcript（需与 Prover 使用相同初始状态）
//
// 返回 true 表示验证通过
func (v *Verifier) Verify(proof *Proof, transcript *Transcript) bool {
	if proof == nil {
		return false
	}
	if len(proof.Rounds) != v.params.FRIRounds {
		return false
	}

	// 预计算 NTT 域
	field.PrecomputeRootsOfUnity()
	domain := rs.GetNTTDomain(v.params.CodewordLen())

	// 重放 Fiat-Shamir：吸收初始 root
	transcript.AbsorbFieldDigest(proof.InitialMerkleRoot)

	currentRoot := proof.InitialMerkleRoot
	currentDomain := domain

	// 逐轮验证
	for round := 0; round < v.params.FRIRounds; round++ {
		rp := proof.Rounds[round]
		isLast := round == v.params.FRIRounds-1

		// 验证当前轮的 Merkle Root 与 transcript 一致
		if !fieldDigestEqual(rp.MerkleRoot, currentRoot) {
			return false
		}

		// 获取折叠参数 alpha（重放 Fiat-Shamir）
		alpha := transcript.ChallengeField()

		n := len(currentDomain)
		halfN := n / 2

		// 获取期望的查询位置（重放 Fiat-Shamir）
		expectedIndices := transcript.ChallengeIndices(halfN, v.params.QueriesPerRound)

		if len(rp.Queries) != len(expectedIndices) {
			return false
		}

		// 确定下一轮的 Merkle Root（非最后一轮）
		var nextRoot hash.FieldDigest
		if !isLast {
			nextRoot = proof.Rounds[round+1].MerkleRoot
		}

		// 验证每个查询
		for qi, qp := range rp.Queries {
			expectedIdx := expectedIndices[qi]
			if qp.IndexA != expectedIdx {
				return false
			}
			if qp.IndexB != expectedIdx+halfN {
				return false
			}

			// 验证 Merkle 路径 A
			leafHashA := v.hasher.HashFields([]field.Element{qp.ValueA})
			if !hash.VerifyProof(currentRoot, leafHashA, qp.ProofA, v.hasher) {
				return false
			}

			// 验证 Merkle 路径 B
			leafHashB := v.hasher.HashFields([]field.Element{qp.ValueB})
			if !hash.VerifyProof(currentRoot, leafHashB, qp.ProofB, v.hasher) {
				return false
			}

			// 获取折叠后的值并验证
			var foldedValue field.Element
			if isLast {
				// 最后一轮：从 FinalPoly 直接计算期望折叠值
				foldedDomain := GetFoldedDomain(currentDomain)
				foldedValue = field.EvalPoly(proof.FinalPoly, foldedDomain[expectedIdx])
				// 验证 Prover 声明的 FoldedValue 与 FinalPoly 一致
				if !qp.FoldedValue.Equal(foldedValue) {
					return false
				}
			} else {
				// 非最后一轮：验证 FoldedProof（证明 FoldedValue 出现在下一轮 codeword 的 idx 位置）
				if qp.FoldedProof == nil {
					return false
				}
				foldedValue = qp.FoldedValue
				leafHashFolded := v.hasher.HashFields([]field.Element{qp.FoldedValue})
				if !hash.VerifyProof(nextRoot, leafHashFolded, qp.FoldedProof, v.hasher) {
					return false
				}
			}

			// 验证折叠关系（核心 FRI 可靠性检查）
			domainPoint := currentDomain[expectedIdx]
			if !CheckFoldingRelation(qp.ValueA, qp.ValueB, foldedValue, alpha, domainPoint) {
				return false
			}
		}

		// 非最后一轮：吸收下一轮的 root 到 transcript
		if !isLast {
			transcript.AbsorbFieldDigest(nextRoot)
		}

		currentRoot = nextRoot
		currentDomain = GetFoldedDomain(currentDomain)
	}

	// 验证最终多项式的度数
	if len(proof.FinalPoly) > v.params.FinalPolyDegree+1 {
		return false
	}

	return true
}

// fieldDigestEqual 比较两个 FieldDigest 是否相等
func fieldDigestEqual(a, b hash.FieldDigest) bool {
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}
