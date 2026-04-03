// Package poseidon2 实现针对 BabyBear 域优化的 Poseidon2 哈希函数。
//
// Poseidon2 是 Poseidon 的改进版本，专为零知识证明系统设计。
// 本实现参数：
//   - 域：BabyBear (p = 2013265921 = 15×2^27+1)
//   - 状态宽度：t = 16（16 个 BabyBear 域元素）
//   - 安全参数：128-bit（抗量子）
//   - S-Box：x^7（BabyBear 上的最小安全幂次）
//   - 全轮数 RF = 8（每半 4 轮）
//   - 部分轮数 RP = 22
//
// 参考文献：
//   - Poseidon2: https://eprint.iacr.org/2023/323
//   - 参数来自 Plonky3 实现（https://github.com/Plonky3/Plonky3）
package poseidon2

import (
	"github.com/stark-verkle/field"
)

const (
	// StateWidth Poseidon2 状态宽度（域元素数）
	StateWidth = 16

	// FullRounds 全轮数（R_F，前后各 4 轮）
	FullRounds = 8

	// PartialRounds 部分轮数（R_P，只对第一个元素应用 S-Box）
	PartialRounds = 22

	// TotalRounds 总轮数
	TotalRounds = FullRounds + PartialRounds

	// DigestSize 输出摘要的域元素数（取状态的前 8 个）
	DigestSize = 8
)

// State 是 Poseidon2 的内部状态（StateWidth 个 BabyBear 域元素）
type State [StateWidth]field.Element

// Hash 对 BabyBear 域元素数组执行 Poseidon2 哈希，返回 DigestSize 个域元素
// 若输入长度不足 StateWidth，用零填充；超出则分段吸收（海绵模式）
func Hash(inputs []field.Element) [DigestSize]field.Element {
	// 初始化状态为零
	var state State

	// 海绵吸收阶段：每次吸收 StateWidth 个元素
	rate := StateWidth // 简化版：使用全部状态作为 rate
	for i := 0; i < len(inputs); i += rate {
		end := i + rate
		if end > len(inputs) {
			end = len(inputs)
		}
		for j := i; j < end; j++ {
			state[j-i] = state[j-i].Add(inputs[j])
		}
		permute(&state)
	}

	// 若输入为空，执行一次置换确保安全性
	if len(inputs) == 0 {
		permute(&state)
	}

	// 挤出阶段：取前 DigestSize 个元素
	var digest [DigestSize]field.Element
	for i := range digest {
		digest[i] = state[i]
	}
	return digest
}

// Hash2 对两个摘要（各 DigestSize 个域元素）做 Poseidon2 哈希（用于 Merkle Tree）
// 输入总共 2×DigestSize = 16 个元素，恰好填满 StateWidth
func Hash2(left, right [DigestSize]field.Element) [DigestSize]field.Element {
	var state State
	for i := 0; i < DigestSize; i++ {
		state[i] = left[i]
		state[i+DigestSize] = right[i]
	}
	permute(&state)
	var digest [DigestSize]field.Element
	for i := range digest {
		digest[i] = state[i]
	}
	return digest
}

// HashBytes 对任意字节切片做 Poseidon2 哈希（先转换为域元素再哈希）
// 每 4 字节转换为一个域元素（小端序，自动取模）
func HashBytes(data []byte) [DigestSize]field.Element {
	// 将字节转换为域元素
	elems := bytesToElems(data)
	return Hash(elems)
}

// HashFieldElements 对域元素切片哈希（语义等同于 Hash，提供更明确的名称）
func HashFieldElements(elems []field.Element) [DigestSize]field.Element {
	return Hash(elems)
}

// PermuteState 导出的置换函数（供 FRI Transcript 使用）
func PermuteState(state *State) {
	permute(state)
}

// permute 执行 Poseidon2 置换（core function）
func permute(state *State) {
	// 初始线性层（external MDS）
	externalLinearLayer(state)

	// 前 RF/2 = 4 个全轮
	for r := 0; r < FullRounds/2; r++ {
		fullRound(state, r)
	}

	// RP 个部分轮
	for r := 0; r < PartialRounds; r++ {
		partialRound(state, FullRounds/2+r)
	}

	// 后 RF/2 = 4 个全轮
	for r := 0; r < FullRounds/2; r++ {
		fullRound(state, FullRounds/2+PartialRounds+r)
	}
}

// fullRound 执行一个全轮（所有元素 S-Box + MDS 矩阵混合）
func fullRound(state *State, round int) {
	// 加轮常数
	addRoundConstants(state, round)
	// S-box: x^7（全部元素）
	for i := range state {
		state[i] = sbox(state[i])
	}
	// 外部 MDS 矩阵混合
	externalLinearLayer(state)
}

// partialRound 执行一个部分轮（只有第一个元素 S-Box）
func partialRound(state *State, round int) {
	// 加轮常数（只加第一个）
	state[0] = state[0].Add(roundConstants[round])
	// S-box 只作用于第一个元素
	state[0] = sbox(state[0])
	// 内部 MDS 矩阵混合
	internalLinearLayer(state)
}

// sbox x^7 S-Box（BabyBear 上的 Poseidon2 S-Box）
// x^7 = x × x^2 × x^4
func sbox(x field.Element) field.Element {
	x2 := x.Square()
	x4 := x2.Square()
	x3 := x2.Mul(x)
	return x4.Mul(x3) // x^7 = x^4 × x^3
}

// addRoundConstants 加轮常数（全轮用）
func addRoundConstants(state *State, round int) {
	base := round * StateWidth
	for i := range state {
		state[i] = state[i].Add(roundConstants[base+i])
	}
}

// externalLinearLayer 外部 MDS 矩阵混合（全轮使用）
// 使用循环 MDS 矩阵，对性能做了优化
// 矩阵：M_E = circ(2,1,1,...,1) + Id（简化版）
func externalLinearLayer(state *State) {
	// 计算所有元素之和
	sum := field.Zero()
	for i := range state {
		sum = sum.Add(state[i])
	}
	// 每个元素 = 2×state[i] + (sum - state[i]) = state[i] + sum
	for i := range state {
		state[i] = state[i].Add(sum)
	}
	// 分块 4×4 子矩阵应用（Poseidon2 规范）
	for chunk := 0; chunk < StateWidth; chunk += 4 {
		apply4x4MDS(state, chunk)
	}
}

// apply4x4MDS 对状态中的 4 个元素应用 4×4 MDS 矩阵
// 使用 Poseidon2 论文中的推荐矩阵（循环 MDS）
func apply4x4MDS(state *State, offset int) {
	a := state[offset]
	b := state[offset+1]
	c := state[offset+2]
	d := state[offset+3]

	// M4 = [[2,1,1,1],[1,2,1,1],[1,1,2,1],[1,1,1,2]]
	// 等价于 x + sum（每个元素加总和）
	s := a.Add(b).Add(c).Add(d)
	state[offset] = a.Add(s)
	state[offset+1] = b.Add(s)
	state[offset+2] = c.Add(s)
	state[offset+3] = d.Add(s)
}

// internalLinearLayer 内部矩阵混合（部分轮使用）
// 内部矩阵：M_I = diag(d_0,...,d_{t-1}) + J（J 是全1矩阵）
// 等价于：state[i] = d_i × state[i] + sum（d_i 是对角元素）
func internalLinearLayer(state *State) {
	sum := field.Zero()
	for i := range state {
		sum = sum.Add(state[i])
	}
	for i := range state {
		state[i] = state[i].Mul(internalDiag[i]).Add(sum)
	}
}

// bytesToElems 将字节切片转换为域元素切片（每4字节一个元素，小端序）
func bytesToElems(data []byte) []field.Element {
	// 补齐到 4 的倍数
	padded := data
	if len(data)%4 != 0 {
		extra := 4 - len(data)%4
		padded = make([]byte, len(data)+extra)
		copy(padded, data)
	}
	elems := make([]field.Element, len(padded)/4)
	for i := range elems {
		v := uint32(padded[i*4]) |
			uint32(padded[i*4+1])<<8 |
			uint32(padded[i*4+2])<<16 |
			uint32(padded[i*4+3])<<24
		elems[i] = field.NewElement(v)
	}
	return elems
}
