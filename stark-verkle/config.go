// Package starkverkle 提供 STARK-style Verkle Tree 的配置参数。
// 所有核心参数均可通过 Config 结构体调整，满足生产级灵活性需求。
package starkverkle

// HashType 表示支持的哈希函数类型
type HashType int

const (
	// HashPoseidon2 使用 Poseidon2 域内哈希（推荐，最快）
	HashPoseidon2 HashType = iota
	// HashBlake3 使用 Blake3 字节哈希（备用）
	HashBlake3
	// HashSHA3 使用 SHA3-256（最慢，兼容性最好）
	HashSHA3
)

// Config 包含 STARK-style Verkle Tree 所有可调参数。
// 修改参数后需重新构建树和证明，已有树与新参数不兼容。
type Config struct {
	// Width 每个 Verkle 节点的孩子数量（必须是 2 的幂）
	// 默认值：256，可扩展至 1024
	Width int

	// Rate Reed-Solomon 编码的扩展倍数（blowup factor）
	// Rate × Width = RS codeword 长度
	// 默认值：8（安全性与效率的平衡点）
	Rate int

	// FRIRounds FRI 协议的折叠轮数
	// 通常 = log2(Width × Rate) — log2(FinalPolyDegree)
	// 默认值：11（对于 Width=256, Rate=8 → 2048 点 → 11 轮）
	FRIRounds int

	// QueriesPerRound 每轮 FRI 中随机查询的位置数
	// 更多查询 → 更高安全性，但证明更大
	// 默认值：3（达到 ~128-bit 安全）
	QueriesPerRound int

	// MaxTreeDepth Verkle Tree 最大支持层数
	// 默认值：16
	MaxTreeDepth int

	// HashType 使用的哈希函数类型
	// 默认值：HashPoseidon2
	HashType HashType

	// FinalPolyDegree FRI 最终多项式的最大度数
	// 默认值：0（折叠到常数多项式；FRIRounds=11 恰好将 2048 点 codeword 折叠到 1 个系数）
	FinalPolyDegree int
}

// DefaultConfig 返回生产推荐的默认配置。
// 参数基于 2025 年业界最佳实践（BabyBear + Poseidon2 + FRI）。
func DefaultConfig() *Config {
	return &Config{
		Width:           256,
		Rate:            8,
		FRIRounds:       11,
		QueriesPerRound: 3,
		MaxTreeDepth:    16,
		HashType:        HashPoseidon2,
		FinalPolyDegree: 0,
	}
}

// CodewordLen 返回 RS 编码后的 codeword 总长度（= Width × Rate）
func (c *Config) CodewordLen() int {
	return c.Width * c.Rate
}

// Validate 校验配置参数合法性
// 检查所有参数是否在实现支持的范围内，并与密码学约束一致
func (c *Config) Validate() error {
	if c.Width <= 0 || (c.Width&(c.Width-1)) != 0 {
		return ErrInvalidWidth
	}
	if c.Rate <= 0 || (c.Rate&(c.Rate-1)) != 0 {
		return ErrInvalidRate
	}
	// Width × Rate 不能超过 BabyBear NTT 最大支持长度（2^27）
	codewordLen := c.Width * c.Rate
	if codewordLen > (1 << 27) {
		return ErrCodewordTooLarge
	}
	if c.FRIRounds <= 0 {
		return ErrInvalidFRIRounds
	}
	// FinalPolyDegree+1 必须是 2 的幂，否则 log2(FinalPolyDegree+1) 无整数解，
	// FRI 折叠协议无法在整数轮次后精确终止。
	finalLen := c.FinalPolyDegree + 1
	if finalLen <= 0 || (finalLen&(finalLen-1)) != 0 {
		return ErrInvalidFinalPolyDegree
	}
	// FRIRounds 必须等于 log2(CodewordLen) - log2(FinalPolyDegree+1)
	// 否则折叠轮数与 codeword 长度不匹配，协议无法正确终止
	expectedRounds := log2Config(codewordLen) - log2Config(finalLen)
	if c.FRIRounds != expectedRounds {
		return ErrFRIRoundsMismatch
	}
	if c.QueriesPerRound <= 0 {
		return ErrInvalidQueries
	}
	if c.MaxTreeDepth <= 0 || c.MaxTreeDepth > 32 {
		return ErrInvalidTreeDepth
	}
	// 仅 HashPoseidon2 和 HashSHA3 有完整实现；HashBlake3 当前未实现
	if c.HashType == HashBlake3 {
		return ErrHashTypeNotSupported
	}
	return nil
}

// log2Config 计算 n 的以 2 为底对数（n 必须是 2 的幂且大于 0）
// 不满足时返回 -1（调用方负责保证约束，此函数仅在 Validate 内部使用）
func log2Config(n int) int {
	if n <= 0 {
		return -1
	}
	k := 0
	for n > 1 {
		n >>= 1
		k++
	}
	return k
}
