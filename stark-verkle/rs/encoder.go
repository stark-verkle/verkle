// Package rs 实现 Reed-Solomon 编码器。
//
// 核心功能：
//   - 将 Width=256 个域元素编码为 Width×Rate=2048 个元素的 codeword
//   - 使用 FFT/NTT（BabyBear 域）实现系统化 RS 编码
//   - 支持可配置的 Rate（必须是 2 的幂）
//
// RS 编码本质是多项式求值：
//  1. 把 256 个输入元素看作低度多项式在 {ω^0,...,ω^255} 上的系数
//     （使用 INTT 从求值点恢复系数）
//  2. 在更大的域 {ζ^0,...,ζ^{2047}} 上求值（使用 NTT）
//  3. 结果是 2048 个点的 codeword
package rs

import (
	"github.com/stark-verkle/field"
)

// Encoder Reed-Solomon 编码器
type Encoder struct {
	// width 输入长度（消息长度）
	width int
	// rate 扩展倍数
	rate int
	// codewordLen = width × rate
	codewordLen int
}

// NewEncoder 创建一个新的 RS 编码器
// width 和 rate 必须都是 2 的幂
// width × rate 必须 <= 2^27（BabyBear NTT 最大支持）
func NewEncoder(width, rate int) *Encoder {
	if !isPow2(width) || !isPow2(rate) {
		panic("rs: width and rate must be powers of 2")
	}
	codewordLen := width * rate
	if codewordLen > field.MaxNTTSize {
		panic("rs: codeword length exceeds maximum NTT size")
	}
	return &Encoder{
		width:       width,
		rate:        rate,
		codewordLen: codewordLen,
	}
}

// Encode 将 width 个域元素编码为 codewordLen 个元素的 RS codeword
//
// 编码流程：
//  1. 把 evaluations 视为多项式在 width 个 NTT 点上的求值
//  2. 用 INTT 还原多项式系数
//  3. 用 NTT（在更大的 codewordLen 点域上）重新求值
//
// 输入：evaluations 长度必须等于 width
// 输出：RS codeword，长度等于 codewordLen
func (e *Encoder) Encode(evaluations []field.Element) ([]field.Element, error) {
	if len(evaluations) != e.width {
		return nil, ErrInvalidInputLength
	}

	// 系统化（systematic）RS 编码：
	// 将 evaluations 视为多项式 P 在 width 个小域点 {ω_{width}^0,...,ω_{width}^{width-1}} 上的求值。
	// 步骤：
	//  1. INTT 恢复多项式系数（width 个）
	//  2. 零填充到 codewordLen
	//  3. NTT 在 codewordLen 个大域点上求值
	//
	// 系统化性质：由于大域的 step = Rate，小域点 ω_{width}^j = ω_{codewordLen}^{j*Rate}，
	// 所以 codeword[j*Rate] = P(ω_{codewordLen}^{j*Rate}) = P(ω_{width}^j) = evaluations[j]。
	// 即: codeword[childIdx * Rate] = evaluations[childIdx]，这使 FRI 与向量槽可直接绑定。

	// Step 1: INTT 恢复多项式系数
	coeffs := make([]field.Element, e.width)
	copy(coeffs, evaluations)
	field.INTT(coeffs)

	// Step 2: 零填充到 codewordLen
	codeword := make([]field.Element, e.codewordLen)
	copy(codeword, coeffs)

	// Step 3: NTT 在 codewordLen 个点上求值
	field.NTT(codeword)

	return codeword, nil
}

// EncodePolynomialCoeffs 从多项式系数形式编码（不同于 Encode 的系数意义）
// poly 是多项式系数（升幂），长度 <= width
// 输出：在 codewordLen 个 NTT 点上的求值结果
func (e *Encoder) EncodePolynomialCoeffs(poly []field.Element) ([]field.Element, error) {
	if len(poly) > e.width {
		return nil, ErrPolynomialDegreeTooHigh
	}
	// 零填充到 codewordLen
	codeword := make([]field.Element, e.codewordLen)
	copy(codeword, poly)
	field.NTT(codeword)
	return codeword, nil
}

// Decode 从 codeword 中恢复原始多项式系数（用于测试和验证）
// 对于 FRI 协议，不需要解码，此函数主要用于测试
func (e *Encoder) Decode(codeword []field.Element) ([]field.Element, error) {
	if len(codeword) != e.codewordLen {
		return nil, ErrInvalidCodewordLength
	}
	// INTT
	coeffs := make([]field.Element, e.codewordLen)
	copy(coeffs, codeword)
	field.INTT(coeffs)
	// 验证 coeffs[width:] 应该是 0（低度多项式的条件）
	return coeffs[:e.width], nil
}

// Width 返回消息长度（输入元素数）
func (e *Encoder) Width() int { return e.width }

// Rate 返回扩展倍数
func (e *Encoder) Rate() int { return e.rate }

// CodewordLen 返回编码后的 codeword 长度
func (e *Encoder) CodewordLen() int { return e.codewordLen }

// EvalAt 在指定点 x 处对 codeword 对应的多项式求值
// 用于 FRI 验证中的 out-of-domain 求值
func (e *Encoder) EvalAt(poly []field.Element, x field.Element) field.Element {
	return field.EvalPoly(poly, x)
}

// isPow2 判断是否是 2 的幂
func isPow2(n int) bool {
	return n > 0 && (n&(n-1)) == 0
}

// 错误类型
var (
	ErrInvalidInputLength      = rsError("input length must equal encoder width")
	ErrInvalidCodewordLength   = rsError("codeword length must equal encoder codeword length")
	ErrPolynomialDegreeTooHigh = rsError("polynomial degree exceeds encoder width")
)

type rsError string

func (e rsError) Error() string { return "rs: " + string(e) }
