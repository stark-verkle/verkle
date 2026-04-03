// Package field - element.go 提供 Element 类型的辅助方法、批量操作和序列化支持。
package field

import (
	"encoding/binary"
	"math/bits"
)

// --- 批量操作（缓存友好，向量化友好）---

// AddInPlace 批量原地加法：dst[i] += src[i]
// 要求 dst 和 src 长度相等
func AddInPlace(dst, src []Element) {
	if len(dst) != len(src) {
		panic("field: AddInPlace length mismatch")
	}
	for i := range dst {
		dst[i] = dst[i].Add(src[i])
	}
}

// SubInPlace 批量原地减法：dst[i] -= src[i]
func SubInPlace(dst, src []Element) {
	if len(dst) != len(src) {
		panic("field: SubInPlace length mismatch")
	}
	for i := range dst {
		dst[i] = dst[i].Sub(src[i])
	}
}

// ScalarMulInPlace 标量批量乘法：dst[i] *= scalar
func ScalarMulInPlace(dst []Element, scalar Element) {
	for i := range dst {
		dst[i] = dst[i].Mul(scalar)
	}
}

// DotProduct 计算两个向量的点积（内积）
func DotProduct(a, b []Element) Element {
	if len(a) != len(b) {
		panic("field: DotProduct length mismatch")
	}
	acc := Zero()
	for i := range a {
		acc = acc.Add(a[i].Mul(b[i]))
	}
	return acc
}

// --- 域元素的序列化/反序列化 ---

// Marshal 将域元素序列化为 4 字节小端序（普通整数形式）
func (e Element) Marshal() [4]byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], e.ToUint32())
	return b
}

// MarshalToSlice 将域元素序列化追加到切片
func (e Element) MarshalToSlice(buf []byte) []byte {
	b := e.Marshal()
	return append(buf, b[:]...)
}

// UnmarshalSlice 从字节切片反序列化域元素（读取前4字节）
func UnmarshalSlice(b []byte) Element {
	if len(b) < 4 {
		panic("field: UnmarshalSlice: buffer too short")
	}
	v := binary.LittleEndian.Uint32(b[:4])
	return NewElement(v)
}

// MarshalElements 批量序列化域元素数组为字节切片
func MarshalElements(elems []Element) []byte {
	buf := make([]byte, len(elems)*4)
	for i, e := range elems {
		binary.LittleEndian.PutUint32(buf[i*4:], e.ToUint32())
	}
	return buf
}

// UnmarshalElements 从字节切片批量反序列化域元素
func UnmarshalElements(data []byte) ([]Element, error) {
	if len(data)%4 != 0 {
		return nil, ErrUnmarshalSize
	}
	n := len(data) / 4
	elems := make([]Element, n)
	for i := range elems {
		v := binary.LittleEndian.Uint32(data[i*4 : i*4+4])
		elems[i] = NewElement(v)
	}
	return elems, nil
}

// ErrUnmarshalSize 反序列化时字节长度不是 4 的倍数
var ErrUnmarshalSize = errUnmarshalSize{}

type errUnmarshalSize struct{}

func (errUnmarshalSize) Error() string {
	return "field: unmarshal: data length must be multiple of 4"
}

// --- 多项式求值辅助 ---

// EvalPoly 在点 x 处求值多项式（系数形式）
// poly[0] + poly[1]*x + poly[2]*x^2 + ... + poly[n-1]*x^{n-1}
// 使用 Horner 法则，复杂度 O(n)
func EvalPoly(poly []Element, x Element) Element {
	if len(poly) == 0 {
		return Zero()
	}
	result := poly[len(poly)-1]
	for i := len(poly) - 2; i >= 0; i-- {
		result = result.Mul(x).Add(poly[i])
	}
	return result
}

// InterpolateLagrange 使用拉格朗日插值从 (x_i, y_i) 对恢复多项式系数
// 返回度数 <= len(xs)-1 的多项式系数（升幂排列）
func InterpolateLagrange(xs, ys []Element) []Element {
	n := len(xs)
	if n != len(ys) {
		panic("field: InterpolateLagrange: xs and ys must have equal length")
	}
	if n == 0 {
		return nil
	}
	// 结果多项式（从零开始）
	result := make([]Element, n)

	for i := 0; i < n; i++ {
		// 计算第 i 个拉格朗日基多项式 L_i(x) 的系数
		// L_i(x) = ∏_{j≠i} (x - x_j) / (x_i - x_j)
		basis := lagrangeBasis(xs, i)
		// 乘以 y_i
		for j := range basis {
			result[j] = result[j].Add(basis[j].Mul(ys[i]))
		}
	}
	return result
}

// lagrangeBasis 计算第 i 个拉格朗日基多项式的系数
func lagrangeBasis(xs []Element, i int) []Element {
	n := len(xs)
	// 分母：∏_{j≠i} (x_i - x_j)
	denom := One()
	for j := 0; j < n; j++ {
		if j != i {
			denom = denom.Mul(xs[i].Sub(xs[j]))
		}
	}
	denomInv := denom.Inv()

	// 分子：∏_{j≠i} (x - x_j)，展开为多项式系数
	num := make([]Element, n)
	num[0] = One()
	deg := 0
	for j := 0; j < n; j++ {
		if j == i {
			continue
		}
		// 乘以 (x - x_j)
		for k := deg; k >= 0; k-- {
			num[k+1] = num[k+1].Add(num[k])
			num[k] = num[k].Mul(xs[j].Neg())
		}
		deg++
	}
	// 除以分母
	for k := 0; k < n; k++ {
		num[k] = num[k].Mul(denomInv)
	}
	return num
}

// --- 位反转置换 ---

// BitReverse 对切片执行位反转置换（NTT 前处理）
// 长度必须是 2 的幂
func BitReverse(a []Element) {
	n := len(a)
	if n == 0 {
		return
	}
	logN := bits.Len(uint(n)) - 1
	for i := range a {
		j := bitReverseIndex(i, logN)
		if i < j {
			a[i], a[j] = a[j], a[i]
		}
	}
}

// bitReverseIndex 对 index 进行 logN 位的位反转
func bitReverseIndex(i, logN int) int {
	rev := 0
	for k := 0; k < logN; k++ {
		rev = (rev << 1) | (i & 1)
		i >>= 1
	}
	return rev
}
