// Package rs - fft.go 提供 RS 包内使用的 FFT 辅助函数
// 主要是对 field 包 NTT 函数的封装和域元素操作辅助
package rs

import "github.com/stark-verkle/field"

// GetNTTDomain 返回 NTT 域的点（n 个 n 次单位根）
// 用于 RS 编码后在确定位置查询 codeword 的值
func GetNTTDomain(n int) []field.Element {
	if !isPow2(n) {
		panic("rs: GetNTTDomain: n must be power of 2")
	}
	k := log2Int(n)
	return field.GetRootsOfUnity(k)
}

// EvalPolyAtNTTPoints 在 NTT 域（n 个单位根）处对多项式求值
// 相当于对长度 n 的系数列表执行 NTT
func EvalPolyAtNTTPoints(coeffs []field.Element, n int) []field.Element {
	if len(coeffs) > n {
		panic("rs: polynomial degree too high for domain size")
	}
	out := make([]field.Element, n)
	copy(out, coeffs)
	field.NTT(out)
	return out
}

// CoeffsToCodeword 将系数形式多项式编码到 codewordLen 点
// width 是多项式度数上界，codewordLen = width × rate
func CoeffsToCodeword(coeffs []field.Element, codewordLen int) []field.Element {
	out := make([]field.Element, codewordLen)
	copy(out, coeffs)
	field.NTT(out)
	return out
}

// log2Int 计算 n（2的幂）的对数
func log2Int(n int) int {
	k := 0
	for n > 1 {
		n >>= 1
		k++
	}
	return k
}
