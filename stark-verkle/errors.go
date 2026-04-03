// Package starkverkle 定义 STARK-style Verkle Tree 所有错误类型。
package starkverkle

import "errors"

// 配置相关错误
var (
	// ErrInvalidWidth Width 不是正整数或不是 2 的幂
	ErrInvalidWidth = errors.New("stark-verkle: width must be a positive power of 2")
	// ErrInvalidRate Rate 不是正整数或不是 2 的幂
	ErrInvalidRate = errors.New("stark-verkle: rate must be a positive power of 2")
	// ErrInvalidFRIRounds FRI 轮数非法
	ErrInvalidFRIRounds = errors.New("stark-verkle: FRI rounds must be positive")
	// ErrInvalidQueries 每轮查询数非法
	ErrInvalidQueries = errors.New("stark-verkle: queries per round must be positive")
	// ErrInvalidTreeDepth 树深度超出范围
	ErrInvalidTreeDepth = errors.New("stark-verkle: tree depth must be between 1 and 32")
	// ErrInvalidFinalPolyDegree FinalPolyDegree+1 不是 2 的幂，协议不支持
	ErrInvalidFinalPolyDegree = errors.New("stark-verkle: FinalPolyDegree+1 must be a power of 2 (use 0 or 1)")
	// ErrCodewordTooLarge Width × Rate 超过 BabyBear NTT 最大支持长度（2^27）
	ErrCodewordTooLarge = errors.New("stark-verkle: width × rate exceeds maximum NTT size (2^27)")
	// ErrFRIRoundsMismatch FRIRounds 与 log2(CodewordLen) - log2(FinalPolyDegree+1) 不一致
	ErrFRIRoundsMismatch = errors.New("stark-verkle: FRIRounds must equal log2(Width*Rate) - log2(FinalPolyDegree+1)")
	// ErrHashTypeNotSupported 指定的哈希类型当前未有完整实现
	ErrHashTypeNotSupported = errors.New("stark-verkle: hash type not supported in current implementation (only Poseidon2 and SHA3)")
)

// 树操作相关错误
var (
	// ErrKeyNotFound 在树中未找到对应键
	ErrKeyNotFound = errors.New("stark-verkle: key not found in tree")
	// ErrKeyTooLong 键长度超过最大树深度支持范围
	ErrKeyTooLong = errors.New("stark-verkle: key path exceeds maximum tree depth")
	// ErrEmptyKey 键为空
	ErrEmptyKey = errors.New("stark-verkle: key must not be empty")
	// ErrTreeNotBuilt 树未构建（未调用 Commit）
	ErrTreeNotBuilt = errors.New("stark-verkle: tree not committed, call Commit() first")
	// ErrDepthExceeded 插入操作超出最大树深
	ErrDepthExceeded = errors.New("stark-verkle: maximum tree depth exceeded")
)

// 证明相关错误
var (
	// ErrProofVerificationFailed 证明验证失败
	ErrProofVerificationFailed = errors.New("stark-verkle: proof verification failed")
	// ErrInvalidProof 证明格式非法（字段缺失/不一致）
	ErrInvalidProof = errors.New("stark-verkle: invalid proof structure")
	// ErrMerklePathInvalid Merkle 路径验证失败
	ErrMerklePathInvalid = errors.New("stark-verkle: invalid merkle path")
	// ErrFRIVerificationFailed FRI 验证失败
	ErrFRIVerificationFailed = errors.New("stark-verkle: FRI verification failed")
	// ErrFoldingCheckFailed FRI 折叠关系校验失败
	ErrFoldingCheckFailed = errors.New("stark-verkle: FRI folding consistency check failed")
)

// 编码相关错误
var (
	// ErrRSEncodingFailed Reed-Solomon 编码失败
	ErrRSEncodingFailed = errors.New("stark-verkle: Reed-Solomon encoding failed")
	// ErrNTTSizeMismatch NTT 输入长度不是 2 的幂
	ErrNTTSizeMismatch = errors.New("stark-verkle: NTT input size must be a power of 2")
	// ErrDomainTooLarge 域大小超过有限域最大支持
	ErrDomainTooLarge = errors.New("stark-verkle: domain size exceeds field capacity")
)

// 序列化相关错误
var (
	// ErrMarshalFailed 序列化失败
	ErrMarshalFailed = errors.New("stark-verkle: proof marshaling failed")
	// ErrUnmarshalFailed 反序列化失败
	ErrUnmarshalFailed = errors.New("stark-verkle: proof unmarshaling failed")
	// ErrInvalidProofVersion 证明版本不兼容
	ErrInvalidProofVersion = errors.New("stark-verkle: proof version mismatch")
)
