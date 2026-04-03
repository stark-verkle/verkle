// Package verkle - params_test.go 针对非默认参数（width/rate/depth）的参数化回归测试。
//
// 验证 bit-slicing 路径映射在不同 width 下均正确工作：
//   - Width=64, Rate=8, FRIRounds=8
//   - Width=128, Rate=4, FRIRounds=8
//
// 这些测试对应 Issue #1（高危）修复：非默认 width 时的 keyChildIndex/keyLevels 正确性。
package verkle

import (
	"bytes"
	"testing"

	"github.com/stark-verkle/fri"
	"github.com/stark-verkle/hash"
)

// newTreeWidth64 创建 Width=64 的测试树
// Width=64 → bitsPerLevel=6，Rate=8 → codeword=512 → FRIRounds=8
func newTreeWidth64() *Tree {
	params := &fri.Params{
		Width:           64,
		Rate:            8,
		FRIRounds:       8,
		QueriesPerRound: 3,
		FinalPolyDegree: 1,
	}
	return NewTreeWithParams(64, 8, params, hash.DefaultHasher())
}

// newTreeWidth128 创建 Width=128 的测试树
// Width=128 → bitsPerLevel=7，Rate=4 → codeword=512 → FRIRounds=8
func newTreeWidth128() *Tree {
	params := &fri.Params{
		Width:           128,
		Rate:            4,
		FRIRounds:       8,
		QueriesPerRound: 3,
		FinalPolyDegree: 1,
	}
	return NewTreeWithParams(128, 8, params, hash.DefaultHasher())
}

// --- Width=64 基础功能 ---

func TestWidth64_PutGet(t *testing.T) {
	tree := newTreeWidth64()
	key := []byte{0x3F, 0x01} // 0x3F = 63 < 64: valid slot at layer 0
	var val [32]byte
	val[0] = 0xAB

	if err := tree.Put(key, val); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	got, ok := tree.Get(key)
	if !ok {
		t.Fatal("Get returned false for existing key")
	}
	if got != val {
		t.Fatalf("Get returned wrong value: got %x, want %x", got, val)
	}
}

func TestWidth64_DirtyPropagation(t *testing.T) {
	tree := newTreeWidth64()
	key := []byte{0x01, 0x02}
	var v1, v2 [32]byte
	v1[0] = 1
	v2[0] = 2

	_ = tree.Put(key, v1)
	root1 := tree.Commit()

	_ = tree.Put(key, v2)
	root2 := tree.Commit()

	if root1 == root2 {
		t.Fatal("Width=64: dirty propagation failed, root unchanged after update")
	}
}

func TestWidth64_CommitDeterministic(t *testing.T) {
	tree := newTreeWidth64()
	key := []byte{0x05, 0x06}
	var v [32]byte
	v[0] = 99

	_ = tree.Put(key, v)
	r1 := tree.Commit()
	r2 := tree.Commit()
	if r1 != r2 {
		t.Fatal("Width=64: Commit is not idempotent")
	}
}

func TestWidth64_ProofVerify(t *testing.T) {
	tree := newTreeWidth64()
	key := []byte{0x10, 0x20}
	var val [32]byte
	val[0] = 77

	if err := tree.Put(key, val); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}
	if !tree.VerifyProof(proof, root) {
		t.Fatal("Width=64: valid proof rejected")
	}
}

func TestWidth64_TamperedValueRejected(t *testing.T) {
	tree := newTreeWidth64()
	key := []byte{0x11, 0x22}
	var val [32]byte
	val[0] = 55

	_ = tree.Put(key, val)
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}

	tampered := *proof
	tampered.Value[0] ^= 0xFF
	if tree.VerifyProof(&tampered, root) {
		t.Fatal("Width=64: tampered value accepted — key/value binding broken")
	}
}

func TestWidth64_SerializationRoundtrip(t *testing.T) {
	tree := newTreeWidth64()
	key := []byte{0x0A, 0x0B}
	var val [32]byte
	val[0] = 42

	_ = tree.Put(key, val)
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}

	data, err := MarshalProof(proof)
	if err != nil {
		t.Fatalf("MarshalProof failed: %v", err)
	}

	recovered, err := UnmarshalProof(data)
	if err != nil {
		t.Fatalf("UnmarshalProof failed: %v", err)
	}

	if !bytes.Equal(recovered.Key, proof.Key) {
		t.Fatalf("key mismatch after round-trip")
	}
	for i, ep := range recovered.EvalProofs {
		if ep.FRIProof == nil {
			t.Fatalf("layer %d: FRIProof nil after deserialization", i)
		}
		if ep.CodewordMerklePath == nil {
			t.Fatalf("layer %d: CodewordMerklePath nil after deserialization", i)
		}
	}
	if !tree.VerifyProof(recovered, root) {
		t.Fatal("Width=64: deserialized proof rejected")
	}
}

func TestWidth64_MultipleKeys(t *testing.T) {
	tree := newTreeWidth64()

	type kv struct {
		key []byte
		val [32]byte
	}
	entries := []kv{
		{[]byte{0x01, 0x01}, [32]byte{1}},
		{[]byte{0x01, 0x02}, [32]byte{2}},
		{[]byte{0x02, 0x01}, [32]byte{3}},
		{[]byte{0x3F, 0x3F}, [32]byte{4}}, // max slot for width=64
	}
	for _, e := range entries {
		if err := tree.Put(e.key, e.val); err != nil {
			t.Fatalf("Put(%x) failed: %v", e.key, err)
		}
	}
	root := tree.Commit()

	for _, e := range entries {
		proof, err := tree.GetProof(e.key)
		if err != nil {
			t.Fatalf("GetProof(%x) failed: %v", e.key, err)
		}
		if !tree.VerifyProof(proof, root) {
			t.Fatalf("Width=64: proof for key %x rejected", e.key)
		}
	}
}

// --- Width=128 基础功能 ---

func TestWidth128_ProofVerify(t *testing.T) {
	tree := newTreeWidth128()
	key := []byte{0x10, 0x20}
	var val [32]byte
	val[0] = 33

	if err := tree.Put(key, val); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}
	if !tree.VerifyProof(proof, root) {
		t.Fatal("Width=128: valid proof rejected")
	}
}

func TestWidth128_TamperedKeyRejected(t *testing.T) {
	tree := newTreeWidth128()
	key := []byte{0x30, 0x40}
	var val [32]byte
	val[0] = 11

	_ = tree.Put(key, val)
	root := tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}

	tampered := *proof
	badKey := make([]byte, len(key))
	copy(badKey, key)
	badKey[0] ^= 0x7F
	tampered.Key = badKey
	if tree.VerifyProof(&tampered, root) {
		t.Fatal("Width=128: tampered key accepted")
	}
}

func TestWidth128_WrongRootRejected(t *testing.T) {
	tree := newTreeWidth128()
	key := []byte{0x50, 0x60}
	var val [32]byte
	val[0] = 22

	_ = tree.Put(key, val)
	tree.Commit()

	proof, err := tree.GetProof(key)
	if err != nil {
		t.Fatalf("GetProof failed: %v", err)
	}

	var wrongRoot [32]byte
	wrongRoot[0] = 0xDE
	wrongRoot[1] = 0xAD
	if tree.VerifyProof(proof, wrongRoot) {
		t.Fatal("Width=128: proof accepted with wrong root")
	}
}

// --- keyChildIndex correctness for Width=64 ---

// TestKeyChildIndexWidth64 手工验证 keyChildIndex 的 bit-slicing 逻辑
// Width=64 → bitsPerLevel=6，每层取键的高 6 位
func TestKeyChildIndexWidth64(t *testing.T) {
	bitsPerLevel := 6 // log2(64)

	cases := []struct {
		key     []byte
		depth   int
		wantIdx int
	}{
		// key[0]=0x3F=0b00111111: depth=0 → top 6 bits = 00 1111 = 15
		{[]byte{0x3F, 0x00}, 0, 15},
		// key[0]=0xFC=0b11111100: depth=0 → top 6 bits = 11 1111 = 63
		{[]byte{0xFC, 0x00}, 0, 63},
		// key[0]=0x00: depth=0 → 0
		{[]byte{0x00, 0xFF}, 0, 0},
		// depth=1: bits 6..11 of key stream
		// key=0b11111100_00000000: bits 6..11 = 000000 = 0
		{[]byte{0xFC, 0x00}, 1, 0},
		// key=0b00000000_11110000: bits 6..11 of stream:
		//   bit6=key[0]bit1=0, bit7=key[0]bit0=0, bit8=key[1]bit7=1, bit9=key[1]bit6=1,
		//   bit10=key[1]bit5=1, bit11=key[1]bit4=1 → 0b001111 = 15
		{[]byte{0x00, 0xF0}, 1, 15},
	}

	for _, tc := range cases {
		got := keyChildIndex(tc.key, tc.depth, bitsPerLevel)
		if got != tc.wantIdx {
			t.Errorf("keyChildIndex(key=%x, depth=%d, bitsPerLevel=%d) = %d, want %d",
				tc.key, tc.depth, bitsPerLevel, got, tc.wantIdx)
		}
	}
}

// TestNewTreeWithParams_WidthMismatch 验证 friParams.Width != width 时 panic
func TestNewTreeWithParams_WidthMismatch(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic when friParams.Width != width, got none")
		}
	}()
	params := &fri.Params{Width: 128, Rate: 8, FRIRounds: 10, QueriesPerRound: 3, FinalPolyDegree: 1}
	NewTreeWithParams(64, 8, params, hash.DefaultHasher())
}

// TestNewTreeWithParams_NonPowerOfTwoWidth 验证 width 非 2 的幂时 panic
func TestNewTreeWithParams_NonPowerOfTwoWidth(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for non-power-of-two width, got none")
		}
	}()
	params := &fri.Params{Width: 100, Rate: 8, FRIRounds: 10, QueriesPerRound: 3, FinalPolyDegree: 1}
	NewTreeWithParams(100, 8, params, hash.DefaultHasher())
}

// TestNewTreeWithParams_NilFRIParams 验证 friParams=nil 时 panic
func TestNewTreeWithParams_NilFRIParams(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for nil friParams, got none")
		}
	}()
	NewTreeWithParams(64, 8, nil, hash.DefaultHasher())
}
