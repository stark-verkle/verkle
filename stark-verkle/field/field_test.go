package field_test

import (
	"testing"

	"github.com/stark-verkle/field"
)

// TestBabyBearModulus 验证模数是否正确（p = 15×2^27+1）
func TestBabyBearModulus(t *testing.T) {
	expected := uint32(15<<27 + 1)
	if field.Modulus != expected {
		t.Errorf("Modulus = %d, want %d", field.Modulus, expected)
	}
}

// TestFieldArithmetic 测试基本域运算
func TestFieldArithmetic(t *testing.T) {
	a := field.NewElement(12345)
	b := field.NewElement(67890)

	// 加法
	sum := a.Add(b)
	expected := field.NewElement((12345 + 67890) % field.Modulus)
	if !sum.Equal(expected) {
		t.Errorf("Add: got %d, want %d", sum.ToUint32(), expected.ToUint32())
	}

	// 减法
	diff := a.Sub(b)
	expectedDiff := field.NewElement((field.Modulus + 12345 - 67890) % field.Modulus)
	if !diff.Equal(expectedDiff) {
		t.Errorf("Sub: got %d, want %d", diff.ToUint32(), expectedDiff.ToUint32())
	}

	// 乘法：检验 1×a = a
	one := field.One()
	if !a.Mul(one).Equal(a) {
		t.Errorf("Mul by one failed: got %d, want %d", a.Mul(one).ToUint32(), a.ToUint32())
	}

	// 乘法：检验 0×a = 0
	zero := field.Zero()
	if !a.Mul(zero).Equal(zero) {
		t.Errorf("Mul by zero failed")
	}
}

// TestFieldInverse 测试乘法逆元
func TestFieldInverse(t *testing.T) {
	a := field.NewElement(42)
	aInv := a.Inv()
	product := a.Mul(aInv)
	one := field.One()
	if !product.Equal(one) {
		t.Errorf("Inv: a × a^{-1} = %d, want 1", product.ToUint32())
	}

	// 0 的逆元是 0（规范）
	zero := field.Zero()
	if !zero.Inv().Equal(zero) {
		t.Errorf("Inv of 0 should be 0")
	}
}

// TestFieldExp 测试快速幂
func TestFieldExp(t *testing.T) {
	g := field.NewElement(field.Generator)
	// g^{p-1} 应该等于 1（费马小定理）
	one := g.Exp(field.Modulus - 1)
	if !one.Equal(field.One()) {
		t.Errorf("g^{p-1} != 1, got %d", one.ToUint32())
	}

	// g^0 = 1
	if !g.Exp(0).Equal(field.One()) {
		t.Errorf("g^0 != 1")
	}
}

// TestNTT 测试 NTT 和 INTT 的正确性（NTT then INTT = identity）
func TestNTT(t *testing.T) {
	n := 256
	original := make([]field.Element, n)
	for i := range original {
		original[i] = field.NewElement(uint32(i + 1))
	}

	// 复制
	data := make([]field.Element, n)
	copy(data, original)

	// NTT
	field.NTT(data)

	// INTT 应该恢复原始数据
	field.INTT(data)

	for i := range original {
		if !data[i].Equal(original[i]) {
			t.Errorf("NTT+INTT mismatch at index %d: got %d, want %d",
				i, data[i].ToUint32(), original[i].ToUint32())
			break
		}
	}
}

// TestNTT2048 测试 2048 点 NTT（RS 编码所需）
func TestNTT2048(t *testing.T) {
	n := 2048
	data := make([]field.Element, n)
	original := make([]field.Element, n)
	for i := range data {
		v := field.NewElement(uint32(i * 7 % int(field.Modulus)))
		data[i] = v
		original[i] = v
	}

	field.NTT(data)
	field.INTT(data)

	for i := range original {
		if !data[i].Equal(original[i]) {
			t.Errorf("NTT2048+INTT mismatch at index %d", i)
			break
		}
	}
}

// TestPrimitiveRootOfUnity 测试单位根的正确性
func TestPrimitiveRootOfUnity(t *testing.T) {
	for k := 1; k <= 11; k++ {
		omega := field.PrimitiveRootOfUnity(k)
		n := 1 << k
		// omega^n = 1
		one := omega.Exp(uint32(n))
		if !one.Equal(field.One()) {
			t.Errorf("k=%d: omega^{2^k} != 1, got %d", k, one.ToUint32())
		}
		// omega^{n/2} != 1（omega 的阶恰好是 2^k）
		if k > 1 {
			half := omega.Exp(uint32(n / 2))
			if half.Equal(field.One()) {
				t.Errorf("k=%d: omega^{2^{k-1}} == 1 (order too small)", k)
			}
		}
	}
}

// --- 基准测试 ---

// BenchmarkNTT256 BabyBear NTT 256 点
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

// BenchmarkNTT2048 BabyBear NTT 2048 点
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

// BenchmarkFieldMul Montgomery 乘法性能
func BenchmarkFieldMul(b *testing.B) {
	a := field.NewElement(123456789)
	c := field.NewElement(987654321)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a = a.Mul(c)
	}
}
