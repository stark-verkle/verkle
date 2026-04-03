// Package field - fft.go 实现 BabyBear 域上的 NTT（Number Theoretic Transform）
// 和 INTT（Inverse NTT），支持 2^1 ~ 2^27 点变换。
//
// 算法：Cooley-Tukey 蝶形网络（迭代版本，缓存友好）
// 位反转置换使用 BitReverse 函数（见 element.go）
package field

import "sync"

// NTT 执行 BabyBear 域上的正向 NTT（就地操作）
// 输入：系数形式的多项式 a[0..n-1]
// 输出：求值形式（在 n 个单位根处的值），就地覆盖输入
// n 必须是 2 的幂，且 n <= 2^27
func NTT(a []Element) {
	n := len(a)
	if n <= 1 {
		return
	}
	if !isPowerOfTwo(n) {
		panic("field: NTT: length must be a power of 2")
	}
	logN := log2(n)
	if logN > TwoAdicity {
		panic("field: NTT: length exceeds maximum NTT size (2^27)")
	}

	// Step 1: 位反转置换
	BitReverse(a)

	// Step 2: Cooley-Tukey 蝶形（迭代，从小到大）
	// 预计算每层的单位根
	for s := 1; s <= logN; s++ {
		m := 1 << s    // 当前子问题大小
		half := m >> 1 // 蝶形跨度
		// omega = 2^s 次单位根
		omega := PrimitiveRootOfUnity(s)
		for k := 0; k < n; k += m {
			w := One() // w = omega^0 = 1
			for j := 0; j < half; j++ {
				// 蝶形运算：
				// t = w × a[k+j+half]
				// a[k+j+half] = a[k+j] - t
				// a[k+j]      = a[k+j] + t
				t := w.Mul(a[k+j+half])
				u := a[k+j]
				a[k+j] = u.Add(t)
				a[k+j+half] = u.Sub(t)
				w = w.Mul(omega)
			}
		}
	}
}

// INTT 执行 BabyBear 域上的逆向 NTT（就地操作）
// 输入：求值形式的多项式（NTT 输出）
// 输出：系数形式（就地覆盖）
// 会自动乘以 n^{-1} 归一化
func INTT(a []Element) {
	n := len(a)
	if n <= 1 {
		return
	}
	if !isPowerOfTwo(n) {
		panic("field: INTT: length must be a power of 2")
	}
	logN := log2(n)
	if logN > TwoAdicity {
		panic("field: INTT: length exceeds maximum NTT size (2^27)")
	}

	// Step 1: 位反转置换
	BitReverse(a)

	// Step 2: 使用共轭单位根（omega^{-1}）做 Gentleman-Sande 蝶形
	for s := 1; s <= logN; s++ {
		m := 1 << s
		half := m >> 1
		// 使用该层单位根的逆（omega^{-1}）
		omega := PrimitiveRootOfUnity(s).Inv()
		for k := 0; k < n; k += m {
			w := One()
			for j := 0; j < half; j++ {
				t := w.Mul(a[k+j+half])
				u := a[k+j]
				a[k+j] = u.Add(t)
				a[k+j+half] = u.Sub(t)
				w = w.Mul(omega)
			}
		}
	}

	// Step 3: 除以 n（归一化）
	nInv := NewElement(uint32(n)).Inv()
	ScalarMulInPlace(a, nInv)
}

// NTTCoeffsToEvals 将系数形式多项式转换为求值形式（同 NTT，但语义更清晰）
// 返回新切片，不修改输入
func NTTCoeffsToEvals(coeffs []Element) []Element {
	out := make([]Element, len(coeffs))
	copy(out, coeffs)
	NTT(out)
	return out
}

// NTTEvalsToCoeffs 将求值形式多项式转换为系数形式（同 INTT）
// 返回新切片，不修改输入
func NTTEvalsToCoeffs(evals []Element) []Element {
	out := make([]Element, len(evals))
	copy(out, evals)
	INTT(out)
	return out
}

// ExpandDomain 将长度为 n 的多项式（系数形式）扩展到长度为 n×rate 的求值形式
// 这是 Reed-Solomon 编码的核心操作
// rate 必须是正整数（通常为 2 的幂）
func ExpandDomain(coeffs []Element, rate int) []Element {
	n := len(coeffs)
	m := n * rate
	if !isPowerOfTwo(m) {
		panic("field: ExpandDomain: expanded size must be power of 2")
	}
	// 零填充到 m
	expanded := make([]Element, m)
	copy(expanded, coeffs)
	// NTT 在 m 点上求值
	NTT(expanded)
	return expanded
}

// --- 并行 NTT（大规模）---

// nttParallelThreshold 超过此长度时使用并行蝶形
const nttParallelThreshold = 1 << 15 // 32768

// NTTParallel 并行版 NTT（适用于超大规模，n >= 2^15）
// 对于小规模，建议直接使用 NTT
func NTTParallel(a []Element) {
	n := len(a)
	if n < nttParallelThreshold {
		NTT(a)
		return
	}
	if !isPowerOfTwo(n) {
		panic("field: NTTParallel: length must be a power of 2")
	}
	logN := log2(n)

	BitReverse(a)

	for s := 1; s <= logN; s++ {
		m := 1 << s
		half := m >> 1
		omega := PrimitiveRootOfUnity(s)

		// 当子问题足够多时并行化
		numGroups := n / m
		if numGroups >= 4 && m >= 16 {
			var wg sync.WaitGroup
			for k := 0; k < n; k += m {
				wg.Add(1)
				go func(base int) {
					defer wg.Done()
					w := One()
					for j := 0; j < half; j++ {
						t := w.Mul(a[base+j+half])
						u := a[base+j]
						a[base+j] = u.Add(t)
						a[base+j+half] = u.Sub(t)
						w = w.Mul(omega)
					}
				}(k)
			}
			wg.Wait()
		} else {
			for k := 0; k < n; k += m {
				w := One()
				for j := 0; j < half; j++ {
					t := w.Mul(a[k+j+half])
					u := a[k+j]
					a[k+j] = u.Add(t)
					a[k+j+half] = u.Sub(t)
					w = w.Mul(omega)
				}
			}
		}
	}
}

// --- 单位根表（预计算，用于加速）---

// rootsOfUnityCache 缓存各层的单位根序列
var rootsOfUnityCache [TwoAdicity + 1][]Element
var rootsOnce sync.Once

// PrecomputeRootsOfUnity 预计算所有层次的单位根（线程安全，只执行一次）
func PrecomputeRootsOfUnity() {
	rootsOnce.Do(func() {
		for k := 1; k <= TwoAdicity; k++ {
			n := 1 << k
			omega := PrimitiveRootOfUnity(k)
			roots := make([]Element, n)
			roots[0] = One()
			for i := 1; i < n; i++ {
				roots[i] = roots[i-1].Mul(omega)
			}
			rootsOfUnityCache[k] = roots
		}
	})
}

// GetRootsOfUnity 返回 2^k 个单位根（需先调用 PrecomputeRootsOfUnity）
func GetRootsOfUnity(k int) []Element {
	if k < 1 || k > TwoAdicity {
		panic("field: GetRootsOfUnity: k out of range")
	}
	if rootsOfUnityCache[k] == nil {
		PrecomputeRootsOfUnity()
	}
	return rootsOfUnityCache[k]
}

// --- 辅助函数 ---

// isPowerOfTwo 判断 n 是否是 2 的幂（n > 0）
func isPowerOfTwo(n int) bool {
	return n > 0 && (n&(n-1)) == 0
}

// log2 计算 n 以 2 为底的对数（n 必须是 2 的幂）
func log2(n int) int {
	result := 0
	for n > 1 {
		n >>= 1
		result++
	}
	return result
}
