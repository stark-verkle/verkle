// Package fri - prover.go 实现 FRI Prover（证明生成器）。
//
// Prover 的工作流程：
//  1. 接收 RS codeword（由 RS 编码器生成）
//  2. 对 codeword 构建 Merkle Tree，提交根哈希
//  3. 通过 Fiat-Shamir 获取随机挑战 alpha
//  4. 执行 FRI 折叠，重复 FRIRounds 轮
//  5. 为每轮的随机查询位置生成 Merkle 路径证明
//  6. 输出完整的 FRI 证明
package fri

import (
	"github.com/stark-verkle/field"
	"github.com/stark-verkle/hash"
	"github.com/stark-verkle/rs"
)

// Prover FRI 证明生成器
type Prover struct {
	params  *Params
	hasher  hash.Hasher
	encoder *rs.Encoder
}

// NewProver 创建新的 FRI Prover
func NewProver(params *Params, hasher hash.Hasher) *Prover {
	if hasher == nil {
		hasher = hash.DefaultHasher()
	}
	return &Prover{
		params:  params,
		hasher:  hasher,
		encoder: rs.NewEncoder(params.Width, params.Rate),
	}
}

// Prove 对给定的 RS codeword 生成 FRI 证明
//
// 参数：
//   - codeword: 已经过 RS 编码的 codeword（长度 = Width × Rate）
//   - transcript: Fiat-Shamir transcript（用于生成随机挑战）
//
// 返回完整的 FRI 证明
func (p *Prover) Prove(codeword []field.Element, transcript *Transcript) (*Proof, error) {
	if len(codeword) != p.params.CodewordLen() {
		return nil, errInvalidCodewordLen
	}

	// 预计算 NTT 域（初始域点）
	field.PrecomputeRootsOfUnity()
	domain := rs.GetNTTDomain(p.params.CodewordLen())

	// 当前 codeword（每轮折叠后更新）
	current := make([]field.Element, len(codeword))
	copy(current, codeword)
	currentDomain := domain

	// 初始 Merkle Tree（提交初始 codeword）
	currentTree := BuildMerkleTree(current, p.hasher)
	initialRoot := currentTree.Root()
	transcript.AbsorbFieldDigest(initialRoot)

	rounds := make([]RoundProof, 0, p.params.FRIRounds)

	for round := 0; round < p.params.FRIRounds; round++ {
		isLast := round == p.params.FRIRounds-1
		currentRoot := currentTree.Root()

		// Step 1: 获取 Fiat-Shamir 挑战
		alpha := transcript.ChallengeField()
		n := len(current)
		halfN := n / 2
		queryIndices := transcript.ChallengeIndices(halfN, p.params.QueriesPerRound)

		// Step 2: 折叠当前 codeword
		folded := Fold(current, alpha, currentDomain)
		foldedDomain := GetFoldedDomain(currentDomain)

		// Step 3: 处理下一轮状态
		// 非最后一轮：构建下一轮 Merkle Tree 并吸收 root 到 transcript
		// 最后一轮：计算 FinalPoly（不再构建 Merkle Tree，不吸收 root）
		var nextTree *hash.MerkleTree
		var finalPoly []field.Element
		if isLast {
			finalCoeffs := make([]field.Element, len(folded))
			copy(finalCoeffs, folded)
			field.INTT(finalCoeffs)
			finalPolyLen := p.params.FinalPolyDegree + 1
			if finalPolyLen > len(finalCoeffs) {
				finalPolyLen = len(finalCoeffs)
			}
			finalPoly = finalCoeffs[:finalPolyLen]
		} else {
			nextTree = BuildMerkleTree(folded, p.hasher)
			transcript.AbsorbFieldDigest(nextTree.Root())
		}

		// Step 4: 生成查询证明（折叠后才能填充 FoldedValue/FoldedProof）
		queries := make([]QueryProof, 0, p.params.QueriesPerRound)
		for _, idx := range queryIndices {
			mirrorIdx := idx + halfN
			valueA := current[idx]
			valueB := current[mirrorIdx]
			proofA := currentTree.GetProof(idx)
			proofB := currentTree.GetProof(mirrorIdx)

			var foldedValue field.Element
			var foldedProof *hash.MerklePath
			if isLast {
				// 最后一轮：FoldedValue 来自 FinalPoly 在折叠域点的求值，无 Merkle 路径
				foldedValue = field.EvalPoly(finalPoly, foldedDomain[idx])
				foldedProof = nil
			} else {
				// 非最后一轮：FoldedValue 是折叠后 codeword 在 idx 位置的值
				foldedValue = folded[idx]
				foldedProof = nextTree.GetProof(idx)
			}

			queries = append(queries, QueryProof{
				IndexA:      idx,
				ValueA:      valueA,
				ProofA:      proofA,
				IndexB:      mirrorIdx,
				ValueB:      valueB,
				ProofB:      proofB,
				FoldedValue: foldedValue,
				FoldedProof: foldedProof,
			})
		}

		rounds = append(rounds, RoundProof{
			MerkleRoot: currentRoot,
			Queries:    queries,
		})

		// Step 5: 更新当前状态
		current = folded
		currentDomain = foldedDomain
		if !isLast {
			currentTree = nextTree
		}

		// 最后一轮：直接返回
		if isLast {
			return &Proof{
				Rounds:            rounds,
				FinalPoly:         finalPoly,
				InitialMerkleRoot: initialRoot,
			}, nil
		}
	}

	// 理论上不可到达（loop 最后一轮已 return）
	return nil, errInvalidCodewordLen
}

// ProveEvaluation 证明在指定位置的求值
// 同时生成 FRI 证明（证明 codeword 是低度多项式编码）
// 和针对该位置的 Merkle 路径证明（证明值包含在承诺中）
func (p *Prover) ProveEvaluation(
	codeword []field.Element,
	evalIndex int,
	transcript *Transcript,
) (*Proof, *hash.MerklePath, error) {
	friProof, err := p.Prove(codeword, transcript)
	if err != nil {
		return nil, nil, err
	}

	// 为指定位置生成 Merkle 路径
	// 重建初始 Merkle Tree
	initialTree := BuildMerkleTree(codeword, p.hasher)
	path := initialTree.GetProof(evalIndex)

	return friProof, path, nil
}

var errInvalidCodewordLen = friError("codeword length must equal params.CodewordLen()")

type friError string

func (e friError) Error() string { return "fri: " + string(e) }
