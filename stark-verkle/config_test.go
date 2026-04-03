// Package starkverkle - config_test.go 针对 Config.Validate() 的专项单元测试。
//
// 覆盖范围：
//   - 合法配置通过验证
//   - 各字段非法值返回预期错误
//   - FinalPolyDegree+1 非 2 的幂被拒绝
//   - Width×Rate 超过 2^27 被拒绝
//   - FRIRounds 与 codeword 长度不一致被拒绝
//   - HashBlake3 被拒绝
package starkverkle

import (
	"errors"
	"testing"
)

func TestValidate_DefaultConfig(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatalf("DefaultConfig should be valid, got: %v", err)
	}
}

// --- Width ---

func TestValidate_WidthZero(t *testing.T) {
	c := DefaultConfig()
	c.Width = 0
	if !errors.Is(c.Validate(), ErrInvalidWidth) {
		t.Fatalf("expected ErrInvalidWidth, got: %v", c.Validate())
	}
}

func TestValidate_WidthNegative(t *testing.T) {
	c := DefaultConfig()
	c.Width = -1
	if !errors.Is(c.Validate(), ErrInvalidWidth) {
		t.Fatalf("expected ErrInvalidWidth, got: %v", c.Validate())
	}
}

func TestValidate_WidthNotPowerOfTwo(t *testing.T) {
	c := DefaultConfig()
	c.Width = 100
	if !errors.Is(c.Validate(), ErrInvalidWidth) {
		t.Fatalf("expected ErrInvalidWidth for Width=100, got: %v", c.Validate())
	}
}

// --- Rate ---

func TestValidate_RateZero(t *testing.T) {
	c := DefaultConfig()
	c.Rate = 0
	if !errors.Is(c.Validate(), ErrInvalidRate) {
		t.Fatalf("expected ErrInvalidRate, got: %v", c.Validate())
	}
}

func TestValidate_RateNotPowerOfTwo(t *testing.T) {
	c := DefaultConfig()
	c.Rate = 6
	if !errors.Is(c.Validate(), ErrInvalidRate) {
		t.Fatalf("expected ErrInvalidRate for Rate=6, got: %v", c.Validate())
	}
}

// --- CodewordTooLarge ---

func TestValidate_CodewordTooLarge(t *testing.T) {
	// Width=2^14, Rate=2^14 → 2^28 > 2^27
	c := &Config{
		Width:           1 << 14,
		Rate:            1 << 14,
		FRIRounds:       1,
		QueriesPerRound: 3,
		MaxTreeDepth:    4,
		HashType:        HashPoseidon2,
		FinalPolyDegree: 0,
	}
	if !errors.Is(c.Validate(), ErrCodewordTooLarge) {
		t.Fatalf("expected ErrCodewordTooLarge, got: %v", c.Validate())
	}
}

// --- FRIRounds ---

func TestValidate_FRIRoundsZero(t *testing.T) {
	c := DefaultConfig()
	c.FRIRounds = 0
	if !errors.Is(c.Validate(), ErrInvalidFRIRounds) {
		t.Fatalf("expected ErrInvalidFRIRounds, got: %v", c.Validate())
	}
}

func TestValidate_FRIRoundsMismatch(t *testing.T) {
	// Width=256, Rate=8 → codeword=2048 → log2=11, FinalPolyDegree=0 → finalLen=1 → log2=0
	// expectedRounds = 11, setting FRIRounds=10 → mismatch
	c := DefaultConfig()
	c.FRIRounds = 10
	if !errors.Is(c.Validate(), ErrFRIRoundsMismatch) {
		t.Fatalf("expected ErrFRIRoundsMismatch, got: %v", c.Validate())
	}
}

func TestValidate_FRIRoundsConsistentWidth64(t *testing.T) {
	// Width=64, Rate=8 → codeword=512 → log2=9, FinalPolyDegree=1 → finalLen=2 → log2=1
	// expectedRounds = 9-1 = 8
	c := &Config{
		Width:           64,
		Rate:            8,
		FRIRounds:       8,
		QueriesPerRound: 3,
		MaxTreeDepth:    8,
		HashType:        HashPoseidon2,
		FinalPolyDegree: 1,
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Width=64 valid config should pass, got: %v", err)
	}
}

// --- FinalPolyDegree ---

func TestValidate_FinalPolyDegreeZero(t *testing.T) {
	// FinalPolyDegree=0 → finalLen=1=2^0: valid
	// Width=256, Rate=8, codeword=2048, expectedRounds=log2(2048)-log2(1)=11-0=11
	// This is exactly DefaultConfig() — should pass
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatalf("FinalPolyDegree=0 (DefaultConfig) should be valid, got: %v", err)
	}
}

func TestValidate_FinalPolyDegreeNotPowerOfTwoMinusOne(t *testing.T) {
	// FinalPolyDegree=2 → finalLen=3 (not a power of 2) → should fail
	c := DefaultConfig()
	c.FinalPolyDegree = 2
	if !errors.Is(c.Validate(), ErrInvalidFinalPolyDegree) {
		t.Fatalf("expected ErrInvalidFinalPolyDegree for FinalPolyDegree=2, got: %v", c.Validate())
	}
}

func TestValidate_FinalPolyDegreeNegative(t *testing.T) {
	// FinalPolyDegree=-1 → finalLen=0: not a power of 2
	c := DefaultConfig()
	c.FinalPolyDegree = -1
	if !errors.Is(c.Validate(), ErrInvalidFinalPolyDegree) {
		t.Fatalf("expected ErrInvalidFinalPolyDegree for FinalPolyDegree=-1, got: %v", c.Validate())
	}
}

// --- QueriesPerRound ---

func TestValidate_QueriesZero(t *testing.T) {
	c := DefaultConfig()
	c.QueriesPerRound = 0
	if !errors.Is(c.Validate(), ErrInvalidQueries) {
		t.Fatalf("expected ErrInvalidQueries, got: %v", c.Validate())
	}
}

// --- MaxTreeDepth ---

func TestValidate_DepthZero(t *testing.T) {
	c := DefaultConfig()
	c.MaxTreeDepth = 0
	if !errors.Is(c.Validate(), ErrInvalidTreeDepth) {
		t.Fatalf("expected ErrInvalidTreeDepth, got: %v", c.Validate())
	}
}

func TestValidate_DepthTooLarge(t *testing.T) {
	c := DefaultConfig()
	c.MaxTreeDepth = 33
	if !errors.Is(c.Validate(), ErrInvalidTreeDepth) {
		t.Fatalf("expected ErrInvalidTreeDepth, got: %v", c.Validate())
	}
}

// --- HashType ---

func TestValidate_HashBlake3Rejected(t *testing.T) {
	c := DefaultConfig()
	c.HashType = HashBlake3
	if !errors.Is(c.Validate(), ErrHashTypeNotSupported) {
		t.Fatalf("expected ErrHashTypeNotSupported for HashBlake3, got: %v", c.Validate())
	}
}

func TestValidate_HashSHA3Accepted(t *testing.T) {
	c := DefaultConfig()
	c.HashType = HashSHA3
	if err := c.Validate(); err != nil {
		t.Fatalf("HashSHA3 should be accepted, got: %v", err)
	}
}
