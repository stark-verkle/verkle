// Package hash - hash.go 定义统一的哈希接口和工厂方法。
package hash

import (
	"crypto/sha3"
	"encoding/binary"

	"github.com/stark-verkle/field"
	"github.com/stark-verkle/hash/poseidon2"
)

// DigestSize 哈希摘要的字节数（32 字节 = 8 个 BabyBear 域元素 × 4 字节）
const DigestSize = 32

// Digest 是一个 32 字节的哈希摘要
type Digest [DigestSize]byte

// FieldDigest 是 Poseidon2 输出的 8 个域元素摘要
type FieldDigest [poseidon2.DigestSize]field.Element

// Hasher 是统一哈希接口（支持多种后端）
type Hasher interface {
	// HashFields 对域元素数组哈希，返回 FieldDigest
	HashFields(elems []field.Element) FieldDigest
	// HashBytes 对字节切片哈希，返回 Digest
	HashBytes(data []byte) Digest
	// Hash2 对两个 FieldDigest 做节点哈希（用于 Merkle Tree）
	Hash2(left, right FieldDigest) FieldDigest
	// FieldDigestToBytes 将 FieldDigest 转换为 32 字节
	FieldDigestToBytes(fd FieldDigest) Digest
	// BytesToFieldDigest 从 32 字节转换为 FieldDigest
	BytesToFieldDigest(d Digest) FieldDigest
}

// --- Poseidon2 实现 ---

// Poseidon2Hasher Poseidon2 哈希后端（推荐，最快）
type Poseidon2Hasher struct{}

// NewPoseidon2Hasher 返回 Poseidon2 哈希实例
func NewPoseidon2Hasher() Hasher {
	return &Poseidon2Hasher{}
}

func (h *Poseidon2Hasher) HashFields(elems []field.Element) FieldDigest {
	return poseidon2.Hash(elems)
}

func (h *Poseidon2Hasher) HashBytes(data []byte) Digest {
	fd := poseidon2.HashBytes(data)
	return h.FieldDigestToBytes(fd)
}

func (h *Poseidon2Hasher) Hash2(left, right FieldDigest) FieldDigest {
	return poseidon2.Hash2(left, right)
}

func (h *Poseidon2Hasher) FieldDigestToBytes(fd FieldDigest) Digest {
	var d Digest
	for i, e := range fd {
		binary.LittleEndian.PutUint32(d[i*4:], e.ToUint32())
	}
	return d
}

func (h *Poseidon2Hasher) BytesToFieldDigest(d Digest) FieldDigest {
	var fd FieldDigest
	for i := range fd {
		v := binary.LittleEndian.Uint32(d[i*4 : i*4+4])
		fd[i] = field.NewElement(v)
	}
	return fd
}

// --- SHA3-256 实现（兼容/测试用）---

// SHA3Hasher SHA3-256 哈希后端（最慢，仅测试用）
type SHA3Hasher struct{}

func NewSHA3Hasher() Hasher {
	return &SHA3Hasher{}
}

func (h *SHA3Hasher) HashFields(elems []field.Element) FieldDigest {
	data := field.MarshalElements(elems)
	d := h.HashBytes(data)
	return h.BytesToFieldDigest(d)
}

func (h *SHA3Hasher) HashBytes(data []byte) Digest {
	hh := sha3.Sum256(data)
	var d Digest
	copy(d[:], hh[:])
	return d
}

func (h *SHA3Hasher) Hash2(left, right FieldDigest) FieldDigest {
	lb := h.FieldDigestToBytes(left)
	rb := h.FieldDigestToBytes(right)
	combined := append(lb[:], rb[:]...)
	d := h.HashBytes(combined)
	return h.BytesToFieldDigest(d)
}

func (h *SHA3Hasher) FieldDigestToBytes(fd FieldDigest) Digest {
	var d Digest
	for i, e := range fd {
		binary.LittleEndian.PutUint32(d[i*4:], e.ToUint32())
	}
	return d
}

func (h *SHA3Hasher) BytesToFieldDigest(d Digest) FieldDigest {
	var fd FieldDigest
	for i := range fd {
		v := binary.LittleEndian.Uint32(d[i*4 : i*4+4])
		fd[i] = field.NewElement(v)
	}
	return fd
}

// DefaultHasher 返回生产级推荐的哈希实现（Poseidon2）
func DefaultHasher() Hasher {
	return NewPoseidon2Hasher()
}
