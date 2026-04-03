// Package field 实现 BabyBear 有限域 (p = 2013265921 = 15 × 2^27 + 1)
// 以及在该域上的高性能 NTT/INTT 运算。
//
// BabyBear 域特性：
//   - 素数阶：p = 2013265921 = 15 × 2^27 + 1
//   - 乘法群阶：p-1 = 15 × 2^27，支持最大 2^27 次 NTT
//   - 原根：g = 31（生成元）
//   - 所有元素用 uint32 存储（标准形式，范围 [0, p)）
package field

// BabyBear 素数：p = 15 × 2^27 + 1 = 2013265921
const (
	// Modulus BabyBear 域的素数模
	Modulus uint32 = 2013265921

	// ModulusU64 模数的 uint64 版本，用于乘法中间计算
	ModulusU64 uint64 = 2013265921

	// Generator 乘法群的生成元（原根 g=31）
	Generator uint32 = 31

	// TwoAdicity 2 的幂次（p-1 = 15 × 2^27，故 TwoAdicity = 27）
	TwoAdicity = 27

	// MaxNTTSize 支持的最大 NTT 大小 = 2^27
	MaxNTTSize = 1 << TwoAdicity
)

// Element 是 BabyBear 域中的一个元素（标准形式，值范围 [0, p)）
type Element uint32

// Zero 返回域中零元素
func Zero() Element { return 0 }

// One 返回域中单位元素
func One() Element { return 1 }

// NewElement 从普通整数创建域元素（自动取模）
func NewElement(v uint32) Element {
	return Element(v % Modulus)
}

// FromUint64 从 uint64 创建域元素（自动取模）
func FromUint64(v uint64) Element {
	return Element(v % ModulusU64)
}

// ToUint32 返回域元素的 uint32 表示（标准形式，范围 [0, p)）
func (e Element) ToUint32() uint32 {
	return uint32(e)
}

// ToUint64 返回域元素的 uint64 表示
func (e Element) ToUint64() uint64 {
	return uint64(e)
}

// Add 域加法：(a + b) mod p
func (a Element) Add(b Element) Element {
	sum := uint64(a) + uint64(b)
	if sum >= ModulusU64 {
		sum -= ModulusU64
	}
	return Element(sum)
}

// Sub 域减法：(a - b) mod p
func (a Element) Sub(b Element) Element {
	if uint32(a) >= uint32(b) {
		return Element(uint32(a) - uint32(b))
	}
	return Element(uint32(a) + Modulus - uint32(b))
}

// Neg 取反：(-a) mod p
func (a Element) Neg() Element {
	if a == 0 {
		return 0
	}
	return Element(Modulus - uint32(a))
}

// Mul 域乘法：(a × b) mod p（使用 uint64 避免溢出）
func (a Element) Mul(b Element) Element {
	return Element((uint64(a) * uint64(b)) % ModulusU64)
}

// Square 域平方
func (a Element) Square() Element {
	return a.Mul(a)
}

// Inv 计算乘法逆元（费马小定理：a^{p-2} mod p）
// 若 a == 0，返回 0
func (a Element) Inv() Element {
	if a == 0 {
		return 0
	}
	return a.Exp(Modulus - 2)
}

// Div 域除法：a / b = a × b^{-1}
func (a Element) Div(b Element) Element {
	return a.Mul(b.Inv())
}

// Exp 快速幂：a^exp mod p
func (a Element) Exp(exp uint32) Element {
	result := One()
	base := a
	for exp > 0 {
		if exp&1 == 1 {
			result = result.Mul(base)
		}
		base = base.Square()
		exp >>= 1
	}
	return result
}

// Equal 比较两个域元素是否相等
func (a Element) Equal(b Element) bool {
	return uint32(a) == uint32(b)
}

// IsZero 判断是否为零元
func (a Element) IsZero() bool {
	return uint32(a) == 0
}

// PrimitiveRootOfUnity 返回 2^k 次单位根
// 满足：omega^{2^k} = 1，且 omega 是最小阶为 2^k 的元素
// k 必须满足 1 <= k <= TwoAdicity
func PrimitiveRootOfUnity(k int) Element {
	if k < 0 || k > TwoAdicity {
		panic("field: k out of range for primitive root of unity")
	}
	// g = 31 是 p-1 = 15×2^27 阶的原根
	// 2^k 次单位根 = g^{(p-1)/2^k} = g^{15 × 2^{27-k}}
	g := NewElement(Generator)
	exp := uint32(15) << uint32(TwoAdicity-k)
	return g.Exp(exp)
}
