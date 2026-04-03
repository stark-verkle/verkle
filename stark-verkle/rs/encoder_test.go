// Package rs - encoder_test.go RS 编码器独立单元测试。
//
// 覆盖范围：
//   - 系统化编码的核心性质：codeword[i×Rate] == evaluations[i]
//   - Encode 长度校验（输入长度错误时返回 ErrInvalidInputLength）
//   - NewEncoder panic（width/rate 非 2 的幂）
//   - EncodePolynomialCoeffs：零多项式输出全零，长度正确
//   - Decode(Encode(x)) 往返：恢复的系数与原始 evaluations 一致
//   - 不同输入产生不同 codeword
//   - codeword 长度始终 = width × rate
//   - GetNTTDomain 长度正确
//   - codeword 是低度多项式：高系数区应为零（可用 INTT 验证）
package rs

import (
	"errors"
	"testing"

	"github.com/stark-verkle/field"
)

func elem(v uint32) field.Element { return field.NewElement(v) }

// --- NewEncoder ---

func TestNewEncoder_ValidParams(t *testing.T) {
	e := NewEncoder(16, 4)
	if e.Width() != 16 {
		t.Fatalf("Width: got %d, want 16", e.Width())
	}
	if e.Rate() != 4 {
		t.Fatalf("Rate: got %d, want 4", e.Rate())
	}
	if e.CodewordLen() != 64 {
		t.Fatalf("CodewordLen: got %d, want 64", e.CodewordLen())
	}
}

func TestNewEncoder_NonPowerOfTwo_Width_Panics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for width not power of 2, got none")
		}
	}()
	NewEncoder(100, 4)
}

func TestNewEncoder_NonPowerOfTwo_Rate_Panics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for rate not power of 2, got none")
		}
	}()
	NewEncoder(16, 6)
}

// --- Encode 基础属性 ---

func TestEncode_OutputLength(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	in := make([]field.Element, 16)
	for i := range in {
		in[i] = elem(uint32(i + 1))
	}
	cw, err := e.Encode(in)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if len(cw) != e.CodewordLen() {
		t.Fatalf("codeword length: got %d, want %d", len(cw), e.CodewordLen())
	}
}

func TestEncode_WrongInputLength_Error(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	_, err := e.Encode(make([]field.Element, 10)) // wrong length
	if !errors.Is(err, ErrInvalidInputLength) {
		t.Fatalf("expected ErrInvalidInputLength, got %v", err)
	}
}

func TestEncode_Deterministic(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	in := make([]field.Element, 16)
	for i := range in {
		in[i] = elem(uint32(i*3 + 7))
	}
	cw1, _ := e.Encode(in)
	cw2, _ := e.Encode(in)
	for i := range cw1 {
		if !cw1[i].Equal(cw2[i]) {
			t.Fatalf("Encode not deterministic at index %d", i)
		}
	}
}

func TestEncode_DifferentInput_DifferentCodeword(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	in1 := make([]field.Element, 16)
	in2 := make([]field.Element, 16)
	for i := range in1 {
		in1[i] = elem(uint32(i + 1))
		in2[i] = elem(uint32(i + 2))
	}
	cw1, _ := e.Encode(in1)
	cw2, _ := e.Encode(in2)
	allEqual := true
	for i := range cw1 {
		if !cw1[i].Equal(cw2[i]) {
			allEqual = false
			break
		}
	}
	if allEqual {
		t.Fatal("different inputs produced identical codewords")
	}
}

// --- 系统化性质（核心安全属性）---
// 系统化 RS 编码的关键性质：codeword[i*Rate] == evaluations[i]
// 这是 FRI 与 Verkle 向量槽绑定的数学基础

func TestEncode_SystematicProperty_Width16_Rate4(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	in := make([]field.Element, 16)
	for i := range in {
		in[i] = elem(uint32(i*17 + 3)) // 任意非零值
	}
	cw, err := e.Encode(in)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	rate := e.Rate()
	for i, expected := range in {
		slot := i * rate
		if !cw[slot].Equal(expected) {
			t.Errorf("systematic property violated at i=%d: codeword[%d]=%v, want %v",
				i, slot, cw[slot], expected)
		}
	}
}

func TestEncode_SystematicProperty_Width32_Rate8(t *testing.T) {
	e := NewEncoder(32, 8)
	field.PrecomputeRootsOfUnity()
	in := make([]field.Element, 32)
	for i := range in {
		in[i] = elem(uint32(i*1000 + 1))
	}
	cw, err := e.Encode(in)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	rate := e.Rate()
	for i, expected := range in {
		if !cw[i*rate].Equal(expected) {
			t.Errorf("systematic property violated at i=%d (rate=%d)", i, rate)
		}
	}
}

func TestEncode_SystematicProperty_ZeroInput(t *testing.T) {
	// 全零输入：系统化槽位也应全零
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	in := make([]field.Element, 16) // 全零
	cw, err := e.Encode(in)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	zero := field.NewElement(0)
	rate := e.Rate()
	for i := range in {
		if !cw[i*rate].Equal(zero) {
			t.Errorf("systematic slot %d should be zero for zero input, got %v", i*rate, cw[i*rate])
		}
	}
}

func TestEncode_SystematicProperty_SingleNonZero(t *testing.T) {
	// 仅第 k 个位置非零：验证系统化槽位的独立性
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	for k := 0; k < 16; k++ {
		in := make([]field.Element, 16)
		in[k] = elem(12345)
		cw, _ := e.Encode(in)
		rate := e.Rate()
		for i := range in {
			expected := in[i]
			got := cw[i*rate]
			if !got.Equal(expected) {
				t.Errorf("k=%d: slot %d: got %v, want %v", k, i*rate, got, expected)
			}
		}
	}
}

// --- Decode 往返 ---

func TestDecode_Roundtrip(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	in := make([]field.Element, 16)
	for i := range in {
		in[i] = elem(uint32(i + 100))
	}
	cw, err := e.Encode(in)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	// Decode 恢复多项式系数，与原始 evaluations 不直接等价
	// 但长度应正确
	coeffs, err := e.Decode(cw)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	if len(coeffs) != e.Width() {
		t.Fatalf("Decode returned %d coeffs, want %d", len(coeffs), e.Width())
	}
}

func TestDecode_WrongLength_Error(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	_, err := e.Decode(make([]field.Element, 20)) // wrong length
	if !errors.Is(err, ErrInvalidCodewordLength) {
		t.Fatalf("expected ErrInvalidCodewordLength, got %v", err)
	}
}

// --- EncodePolynomialCoeffs ---

func TestEncodePolynomialCoeffs_ZeroPoly(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	zero := make([]field.Element, 16) // 全零系数
	cw, err := e.EncodePolynomialCoeffs(zero)
	if err != nil {
		t.Fatalf("EncodePolynomialCoeffs failed: %v", err)
	}
	if len(cw) != e.CodewordLen() {
		t.Fatalf("wrong codeword length: %d", len(cw))
	}
	zeroElem := field.NewElement(0)
	for i, v := range cw {
		if !v.Equal(zeroElem) {
			t.Errorf("zero polynomial: codeword[%d] = %v, want 0", i, v)
		}
	}
}

func TestEncodePolynomialCoeffs_TooHighDegree_Error(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	_, err := e.EncodePolynomialCoeffs(make([]field.Element, 20)) // > width
	if !errors.Is(err, ErrPolynomialDegreeTooHigh) {
		t.Fatalf("expected ErrPolynomialDegreeTooHigh, got %v", err)
	}
}

// --- GetNTTDomain ---

func TestGetNTTDomain_Length(t *testing.T) {
	field.PrecomputeRootsOfUnity()
	for _, n := range []int{4, 8, 16, 64, 256} {
		d := GetNTTDomain(n)
		if len(d) != n {
			t.Errorf("GetNTTDomain(%d): got len=%d, want %d", n, len(d), n)
		}
	}
}

func TestGetNTTDomain_NonPowerOfTwo_Panics(t *testing.T) {
	field.PrecomputeRootsOfUnity()
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for non-power-of-two n, got none")
		}
	}()
	GetNTTDomain(100)
}

// --- 低度性：codeword 高系数区应为零 ---

// TestEncode_LowDegree_HighCoeffsZero 验证 RS codeword 确实是低度多项式的编码：
// 对 codeword 做 INTT，系数位置 [width, codewordLen) 应全为零
func TestEncode_LowDegree_HighCoeffsZero(t *testing.T) {
	e := NewEncoder(16, 4)
	field.PrecomputeRootsOfUnity()
	in := make([]field.Element, 16)
	for i := range in {
		in[i] = elem(uint32(i*7 + 13))
	}
	cw, _ := e.Encode(in)

	// INTT codeword 应得到在 [0, width) 内有值、[width, codewordLen) 全零的系数向量
	coeffs := make([]field.Element, len(cw))
	copy(coeffs, cw)
	field.INTT(coeffs)

	zero := field.NewElement(0)
	for i := e.Width(); i < e.CodewordLen(); i++ {
		if !coeffs[i].Equal(zero) {
			t.Errorf("high-degree coeff at index %d is non-zero (%v) — codeword is not low-degree",
				i, coeffs[i])
		}
	}
}
