// Package fri - folding.go 实现 FRI 协议的折叠（folding）操作。
//
// # FRI 折叠：每轮把长度 2n 的 codeword 折叠为长度 n 的 codeword
//
// 数学原理：
// 设 f(x) 是 codeword 对应的多项式，评估在域 D = {ω^0,...,ω^{2n-1}} 上。
// 给定随机数 α，定义：
//
//	g(x) = (f(x) + f(-x)) / 2 + α × (f(x) - f(-x)) / (2x)
//
// g(x) 是 f(x) 在 D^2 = {ω^0,ω^2,...,ω^{2n-2}} 上的折叠结果。
//
// 对于 NTT 域（ω^n = -1），-x 对应的位置是 i+n（mod 2n）。
package fri

import (
	"github.com/stark-verkle/field"
	"github.com/stark-verkle/hash"
)

// Fold 执行一轮 FRI 折叠：将 2n 个点的 codeword 折叠为 n 个点
//
// 参数：
//   - codeword: 当前轮的 codeword（长度 2n，NTT 求值形式）
//   - alpha: 随机折叠参数（来自 Fiat-Shamir Transcript）
//   - domain: 当前域的点（2n 个 NTT 单位根）
//
// 返回：折叠后的 codeword（长度 n）
func Fold(codeword []field.Element, alpha field.Element, domain []field.Element) []field.Element {
	n2 := len(codeword)
	if n2%2 != 0 {
		panic("fri: Fold: codeword length must be even")
	}
	n := n2 / 2
	result := make([]field.Element, n)

	// Precompute inv2 once (avoids n calls to Exp(p-2))
	inv2 := field.NewElement(2).Inv()
	domLen := len(domain)

	for i := 0; i < n; i++ {
		// f(ω^i) 和 f(ω^{i+n}) = f(-ω^i)（因为 ω^n = -1）
		fPos := codeword[i]   // f(ω^i)
		fNeg := codeword[i+n] // f(-ω^i)

		// FRI folding: g_i = ((f_i + f_{n+i}) + α × (f_i - f_{n+i}) × inv(domain[i])) × inv(2)
		// Optimization: domain is a cyclic group of order domLen, so domain[i]^{-1} = domain[domLen-i]
		// (for i=0, domLen-0 wraps to 0 via bitwise AND since domLen is a power of 2)
		xInv := domain[(domLen-i)&(domLen-1)] // 1 / ω^i，利用循环群性质

		sum := fPos.Add(fNeg)                   // f(ω^i) + f(-ω^i)
		diff := fPos.Sub(fNeg)                  // f(ω^i) - f(-ω^i)
		diffScaled := alpha.Mul(diff).Mul(xInv) // α × diff / ω^i

		result[i] = sum.Add(diffScaled).Mul(inv2)
	}
	return result
}

// FoldSimple 简化版折叠（直接线性组合，不除以 domain 点）
// 用于测试；gᵢ = fᵢ + α × f_{i+n}
// 注意：此版本不等价于标准 FRI，仅用于理解概念
func FoldSimple(codeword []field.Element, alpha field.Element) []field.Element {
	n2 := len(codeword)
	n := n2 / 2
	result := make([]field.Element, n)
	for i := 0; i < n; i++ {
		result[i] = codeword[i].Add(alpha.Mul(codeword[i+n]))
	}
	return result
}

// GetFoldedDomain 计算折叠后的新域点（domain 的平方）
// 折叠一次：{ω^0,ω^1,...,ω^{2n-1}} → {ω^0,ω^2,...,ω^{2n-2}}（长度 n）
func GetFoldedDomain(domain []field.Element) []field.Element {
	n := len(domain) / 2
	folded := make([]field.Element, n)
	for i := range folded {
		// 折叠后域点是原域点的平方（ω^{2i}）
		folded[i] = domain[i].Square()
	}
	return folded
}

// CheckFoldingRelation 验证折叠关系（Verifier 使用）
// 验证：g[indexB] == Fold(f[indexA], f[indexA + n], alpha, domainA[indexA])
// 其中 indexB = indexA（在折叠后的 n 点域中）
func CheckFoldingRelation(
	valueA, valueB field.Element, // 当前轮在 indexA 和 indexA+n 的值
	foldedValue field.Element, // 下一轮在 indexA（mod n）的值
	alpha field.Element,
	domainPoint field.Element, // ω^{indexA}
) bool {
	// 计算期望的折叠值
	inv2 := field.NewElement(2).Inv()
	xInv := domainPoint.Inv()

	sum := valueA.Add(valueB)
	diff := valueA.Sub(valueB)
	diffScaled := alpha.Mul(diff).Mul(xInv)
	expected := sum.Add(diffScaled).Mul(inv2)

	return expected.Equal(foldedValue)
}

// BuildMerkleTree 为当前轮的 codeword 构建 Merkle Tree
// 用于生成查询证明
func BuildMerkleTree(codeword []field.Element, hasher hash.Hasher) *hash.MerkleTree {
	if hasher == nil {
		hasher = hash.DefaultHasher()
	}
	leaves := make([]hash.FieldDigest, len(codeword))
	for i, e := range codeword {
		leaves[i] = hasher.HashFields([]field.Element{e})
	}
	return hash.NewMerkleTree(leaves, hasher)
}
