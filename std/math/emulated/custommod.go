package emulated

import (
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/consensys/gnark/frontend"
)

// ModMul computes a*b mod modulus. Instead of taking modulus as a constant
// parametrized by T, it is passed as an argument. This allows to use a variable
// modulus in the circuit. Type parameter T should be sufficiently big to fit a,
// b and modulus. Recommended to use [emparams.Mod1e512] or
// [emparams.Mod1e4096].
//
// NB! circuit complexity depends on T rather on the actual length of the modulus.
//
// NB! known limitation: the modulus must be a witness or constant element which
// has not been operated on in-circuit, and must be at most the modulus
// represented by T (e.g. 2^4096-1 for [emparams.Mod1e4096]). Passing an element
// with non-zero overflow panics at
// compile time - the carry bounds for the multiplication check are derived from
// the limb width of the modulus, and we do not reduce it implicitly as that
// would silently change the modulus whenever it does not fit T. If reducing it
// is intended, wrap it in [Field.ReduceStrict] explicitly.
//
// The result is congruent to a·b modulo modulus but is not guaranteed to be the
// canonical representative in [0, modulus): it may be any value r' ≡ a·b (mod
// modulus) with r' < 2^(nbLimbs·bpl). For a canonical output (required before
// binary decomposition, comparison, or hashing), use [Field.ModMulCanonical] or
// reduce with [Field.assertLessThanModulus].
func (f *Field[T]) ModMul(a, b *Element[T], modulus *Element[T]) *Element[T] {
	f.checkModulus(modulus)
	// fast path when either of the inputs is zero then result is always zero
	if len(a.Limbs) == 0 || len(b.Limbs) == 0 {
		return f.Zero()
	}
	var target overflowError
	for nbReductions := 0; ; nbReductions++ {
		nextOverflow, err := f.mulPreCondReduced(a, b)
		if err == nil {
			return f.mulMod(a, b, nextOverflow, modulus)
		}
		if !errors.As(err, &target) {
			panic(err)
		}
		if nbReductions >= 2 {
			panic("internal error: custom-modulus multiplication does not fit after reducing both inputs")
		}
		if target.reduceRight {
			b = f.mulMod(b, f.One(), 0, modulus)
		} else {
			a = f.mulMod(a, f.One(), 0, modulus)
		}
	}
}

// ModMulCanonical computes a*b mod modulus and returns the canonical
// representative, asserted to be strictly smaller than modulus. It is
// functionally equivalent to [Field.ModMul] but additionally constrains the
// output to be unique, making it safe for binary decomposition, comparison, or
// hashing. This costs roughly one extra bit-comparison per call; prefer
// [Field.ModMul] for intermediate values in a chain and use this only where a
// canonical result is consumed.
func (f *Field[T]) ModMulCanonical(a, b *Element[T], modulus *Element[T]) *Element[T] {
	res := f.ModMul(a, b, modulus)
	f.assertLessThanModulus(res, modulus)
	return res
}

// ModAdd computes a+b mod modulus. Instead of taking modulus as a constant
// parametrized by T, it is passed as an argument. This allows to use a variable
// modulus in the circuit. Type parameter T should be sufficiently big to fit a,
// b and modulus. Recommended to use [emparams.Mod1e512] or
// [emparams.Mod1e4096].
//
// NB! circuit complexity depends on T rather on the actual length of the modulus.
//
// NB! known limitation: the modulus must be a witness or constant element which
// has not been operated on in-circuit, and must be at most the modulus
// represented by T (e.g. 2^4096-1 for [emparams.Mod1e4096]). Passing an element
// with non-zero overflow panics at
// compile time - the carry bounds for the multiplication check are derived from
// the limb width of the modulus, and we do not reduce it implicitly as that
// would silently change the modulus whenever it does not fit T. If reducing it
// is intended, wrap it in [Field.ReduceStrict] explicitly.
func (f *Field[T]) ModAdd(a, b *Element[T], modulus *Element[T]) *Element[T] {
	f.checkModulus(modulus)
	// [Field.reduceAndOp] is inlined below, but we must keep the limb-width
	// enforcement it performs on its inputs: without it a witness element whose
	// limbs are wider than [FieldParams.BitsPerLimb] (hand-built via
	// [Element.Limbs]) represents a different integer in-circuit than the one a
	// verifier recomposes from the same limbs.
	f.enforceWidthConditional(a)
	f.enforceWidthConditional(b)
	// inlined version of [Field.reduceAndOp] which uses variable-modulus reduction
	var nextOverflow uint
	var err error
	var target overflowError
	for nextOverflow, err = f.addPreCond(a, b); errors.As(err, &target); nextOverflow, err = f.addPreCond(a, b) {
		if errors.As(err, &target) {
			if !target.reduceRight {
				a = f.mulMod(a, f.One(), 0, modulus)
			} else {
				b = f.mulMod(b, f.One(), 0, modulus)
			}
		}
	}
	res := f.add(a, b, nextOverflow)
	return res
}

func (f *Field[T]) modSub(a, b *Element[T], modulus *Element[T]) *Element[T] {
	// like fixed modulus subtraction, but for sub padding need to use hint
	// instead of assuming T as a constant. And when doing as a hint, then need
	// to assert that the padding is a multiple of the modulus (done inside callSubPaddingHint)
	nextOverflow := max(b.overflow+1, a.overflow) + 1
	if nextOverflow > f.maxOverflow() {
		// TODO: in general we should handle it more gracefully, but this method
		// is only used in ModAssertIsEqual which in turn is only used in tests,
		// then for now we avoid automatic overflow handling (like we have for fixed modulus case).
		// We only panic here so that the user would know to manually handle the overflow.
		panic("next overflow would overflow the native field")
	}
	nbLimbs := max(len(a.Limbs), len(b.Limbs))
	limbs := make([]frontend.Variable, nbLimbs)
	padding := f.computeSubPaddingHint(b.overflow, uint(nbLimbs), modulus)
	for i := range limbs {
		limbs[i] = padding.Limbs[i]
		if i < len(a.Limbs) {
			limbs[i] = f.api.Add(limbs[i], a.Limbs[i])
		}
		if i < len(b.Limbs) {
			limbs[i] = f.api.Sub(limbs[i], b.Limbs[i])
		}
	}
	res := f.newInternalElement(limbs, nextOverflow)
	return res
}

// ModAssertIsEqual asserts equality of a and b mod modulus. Instead of taking
// modulus as a constant parametrized by T, it is passed as an argument. This
// allows to use a variable modulus in the circuit. Type parameter T should be
// sufficiently big to fit a, b and modulus. Recommended to use
// [emparams.Mod1e512] or [emparams.Mod1e4096].
//
// NB! circuit complexity depends on T rather on the actual length of the modulus.
//
// NB! known limitation: the modulus must be a witness or constant element which
// has not been operated on in-circuit, and must be at most the modulus
// represented by T (e.g. 2^4096-1 for [emparams.Mod1e4096]). Passing an element
// with non-zero overflow panics at
// compile time - the carry bounds for the multiplication check are derived from
// the limb width of the modulus, and we do not reduce it implicitly as that
// would silently change the modulus whenever it does not fit T. If reducing it
// is intended, wrap it in [Field.ReduceStrict] explicitly.
func (f *Field[T]) ModAssertIsEqual(a, b *Element[T], modulus *Element[T]) {
	f.checkModulus(modulus)
	// as in the fixed-modulus [Field.AssertIsEqual], the inputs must be
	// range-checked here. [Field.modSub] does not enforce the limb widths, and
	// the [Field.enforceWidthConditional] inside [Field.checkZero] is a no-op on
	// the internal element it receives. Without these two calls a hand-built
	// witness with limbs wider than [FieldParams.BitsPerLimb] proves a statement
	// about the signed lift of the limb rather than the value a verifier
	// recomposes.
	f.enforceWidthConditional(a)
	f.enforceWidthConditional(b)
	// like fixed modulus AssertIsEqual, but uses current Sub implementation for
	// computing the diff
	diff := f.modSub(b, a, modulus)
	f.checkZero(diff, modulus)
}

// ModExp computes base^exp mod modulus. Instead of taking modulus as a constant
// parametrized by T, it is passed as an argument. This allows to use a variable
// modulus in the circuit. Type parameter T should be sufficiently big to fit
// base, exp and modulus. Recommended to use [emparams.Mod1e512] or
// [emparams.Mod1e4096].
//
// NB! circuit complexity depends on T rather on the actual length of the modulus.
//
// NB! known limitation: the modulus must be a witness or constant element which
// has not been operated on in-circuit, and must be at most the modulus
// represented by T (e.g. 2^4096-1 for [emparams.Mod1e4096]). Passing an element
// with non-zero overflow panics at
// compile time - the carry bounds for the multiplication check are derived from
// the limb width of the modulus, and we do not reduce it implicitly as that
// would silently change the modulus whenever it does not fit T. If reducing it
// is intended, wrap it in [Field.ReduceStrict] explicitly.
//
// For parameter types T whose emulation modulus is 2^N-1 (e.g.
// [emparams.Mod1e256], [emparams.Mod1e512], [emparams.Mod1e4096]), a witness
// or constant exponent (zero overflow, including [ValueOf] and
// [Field.NewElement]) is interpreted as an integer in [0, 2^N), so 2^N-1 is
// supported without being reduced to 0. An exponent computed in-circuit, or
// any exponent for a parameter type whose modulus is not 2^N-1, is strictly
// reduced modulo T's modulus first so its bit representation is unique.
//
// The implementation uses windowed exponentiation with window size 4, which
// reduces the number of multiplications compared to binary square-and-multiply.
//
// The result is the canonical representative: a single bound assertion
// (result < modulus) is applied to the final output, so it is safe to compare
// or decompose into bits. Intermediate multiplications use [Field.ModMul]
// without the canonicality assertion, keeping the per-call cost low.
func (f *Field[T]) ModExp(base, exp, modulus *Element[T]) *Element[T] {
	f.checkModulus(modulus)
	// Fast path when the base is the compile-time zero constant. The result is
	// then zero for every nonzero exponent, but x^0 == 1 for every x including
	// 0^0, matching the EVM MODEXP specification and [big.Int.Exp]. The
	// exponent is still a free variable here, so the case split has to happen
	// in-circuit; two emulated IsZero calls plus a Select are nevertheless
	// three orders of magnitude cheaper than the windowed ladder below.
	//
	// The modulus == 1 case is special-cased so that the fast path agrees with
	// the general path, which returns 0 there: 1 is not a canonical residue
	// modulo 1, and this method documents a canonical result. A zero modulus
	// needs no handling, as [Field.checkModulus] above already rejects it.
	if base.isStrictZero() {
		var isZeroExp frontend.Variable
		if f.useRawIntegerExp(exp) {
			isZeroExp = f.isZeroLimbs(exp)
		} else {
			isZeroExp = f.IsZero(exp)
		}
		isOneMod := f.IsZero(f.Sub(modulus, f.One()))
		return f.Select(f.api.And(isZeroExp, f.api.Sub(1, isOneMod)), f.One(), f.Zero())
	}

	const windowSize = 4
	const tableSize = 1 << windowSize // 16

	// Build precomputation table: table[i] = base^i for i in [0, 2^windowSize)
	table := make([]*Element[T], tableSize)
	table[0] = f.One()
	table[1] = base
	for i := 2; i < tableSize; i++ {
		table[i] = f.ModMul(table[i-1], base, modulus)
	}

	// Get exponent bits (LSB first). ToBits decomposes the raw limb value.
	// See [Field.useRawIntegerExp] for when strict reduction can be skipped.
	expRed := exp
	if !f.useRawIntegerExp(exp) {
		expRed = f.ReduceStrict(exp)
	}
	expBts := f.ToBits(expRed)
	n := len(expBts)

	// Pad to multiple of windowSize
	padding := (windowSize - (n % windowSize)) % windowSize
	paddedLen := n + padding

	// Process windows from MSB to LSB
	// expBts is LSB-first, so expBts[n-1] is MSB
	numWindows := paddedLen / windowSize

	// Initialize result with table lookup for the MSB window
	// MSB window (window 0) covers bits [(numWindows-1)*windowSize, numWindows*windowSize-1]
	// in the padded representation. Bits at indices >= n are padding zeros.
	msbWindowBits := make([]frontend.Variable, windowSize)
	msbBaseIdx := (numWindows - 1) * windowSize
	for i := 0; i < windowSize; i++ {
		actualIdx := msbBaseIdx + i
		if actualIdx < n {
			msbWindowBits[i] = expBts[actualIdx]
		} else {
			msbWindowBits[i] = 0
		}
	}
	res := f.tableLookup(table, msbWindowBits)

	// Process remaining windows
	for w := 1; w < numWindows; w++ {
		// Square windowSize times
		for i := 0; i < windowSize; i++ {
			res = f.ModMul(res, res, modulus)
		}

		// Extract window bits for this window
		// Window w covers bits from position (numWindows-1-w)*windowSize to (numWindows-w)*windowSize - 1
		// In the original LSB-first array
		windowBits := make([]frontend.Variable, windowSize)
		baseIdx := (numWindows - 1 - w) * windowSize
		for i := 0; i < windowSize; i++ {
			windowBits[i] = expBts[baseIdx+i]
		}

		// Table lookup and multiply
		selected := f.tableLookup(table, windowBits)
		res = f.ModMul(res, selected, modulus)
	}

	// Canonicalize the final output: assert it is strictly smaller than the
	// runtime modulus so the result is unique (safe for comparison, bit
	// decomposition, hashing). Only the returned value is constrained; the
	// intermediate ModMul results are allowed any representative.
	f.assertLessThanModulus(res, modulus)
	return res
}

// isAllOnesModulus reports whether T's emulation modulus is of the form 2^N-1
// (e.g. [emparams.Mod1e256], [emparams.Mod1e512], [emparams.Mod1e4096]).
func (f *Field[T]) isAllOnesModulus() bool {
	p := f.fParams.Modulus()
	if p.Sign() <= 0 {
		return false
	}
	return new(big.Int).Add(p, big.NewInt(1)).TrailingZeroBits() == uint(p.BitLen())
}

// useRawIntegerExp reports whether [Field.ModExp] should interpret exp as its
// raw integer limb value rather than reducing it modulo T's emulation modulus.
//
// This is only enabled for all-ones emulation moduli (2^N-1), where the limb
// width check already bounds the integer to [0, 2^N) and 2^N-1 is a valid
// N-bit input. For any other parameter type T (e.g. a prime field where
// p < 2^BitLen-1), raw limbs could encode exp+p instead of exp, so strict
// reduction is always required.
//
// Even for all-ones moduli, an exponent computed in-circuit is only determined
// modulo 2^N-1 and must be strictly reduced; raw limbs are used only for a
// witness element (non-internal, zero overflow) or an in-circuit constant
// (zero overflow, value <= 2^N-1, covering [ValueOf] and [Field.NewElement]).
func (f *Field[T]) useRawIntegerExp(exp *Element[T]) bool {
	if !f.isAllOnesModulus() || exp.overflow != 0 {
		return false
	}
	if !exp.internal {
		return true
	}
	if v, isConst := f.constantValue(exp); isConst && v.Cmp(f.fParams.Modulus()) <= 0 {
		return true
	}
	return false
}

// checkModulus asserts the invariant the variable-modulus carry bounds rely on:
// every limb of the modulus is at most [FieldParams.BitsPerLimb] bits wide. The
// bound on the k*p coefficients in [Field.mulCarryBound] is derived from that
// width, so a wider limb would make the bound unsound.
//
// For witness and constant moduli the width is enforced (respectively checked)
// where the modulus is used, in [Field.mulMod] and [Field.checkZero]. An element
// which has been operated on in-circuit instead carries the extra width in its
// overflow, and for those we fail at compile time. We deliberately do not reduce
// it for the caller: reducing would silently change the modulus whenever it does
// not fit T. See the note on the exported variable-modulus methods.
//
// It also enforces the documented precondition modulus >= 1. With modulus = 0
// the multiplication check a*b = k*modulus + r pins r = a*b over the integers
// while the hint returns 0, so the system is unsatisfiable - but
// [Field.assertLessThanModulus] computes modulus-1 as a constant-modulus
// subtraction, which for modulus = 0 wraps to Modulus()-1 and makes the
// canonicality assertion silently vacuous. Rejecting zero up front turns that
// into a clear failure instead of an opaque unsatisfied constraint with a
// documented postcondition that does not hold. This is not a soundness fix.
//
// The method adds no constraints for a constant modulus. For a variable modulus
// it adds the non-zero assertion (a couple of constraints) plus the limb range
// checks, which are memoized in [Field.constrainedLimbs] and therefore free for
// any element already used elsewhere in the circuit.
//
// A modulus equal to the modulus represented by T (e.g. 2^4096-1 for
// [emparams.Mod1e4096]) is allowed: the multiplication checks are integer
// identities over the limbs of the modulus and do not rely on it being smaller
// than T's modulus, and [Field.assertLessThanModulus] computes modulus-1
// exactly for it.
func (f *Field[T]) checkModulus(modulus *Element[T]) {
	// populate the limbs in case the modulus was constructed in-circuit with
	// [ValueOf]. Skip when limbs are already allocated so we do not reset
	// cached modReduced / bitsDecomposition flags on internal elements.
	if modulus.Limbs == nil {
		modulus.Initialize(f.api.Compiler().Field())
	}
	if modulus.overflow != 0 {
		panic(fmt.Sprintf("variable modulus has %d bits of overflow: the variable-modulus methods require a witness or constant modulus, see the method documentation", modulus.overflow))
	}
	if len(modulus.Limbs) == 0 {
		// element on zero limbs is the constant zero.
		panic("variable modulus must be non-zero")
	}
	if value, isConstant := f.constantValue(modulus); isConstant {
		if value.Cmp(f.fParams.Modulus()) > 0 {
			panic(fmt.Sprintf("variable modulus must be at most emulation modulus %s", f.fParams.Modulus()))
		}
		if value.Sign() == 0 {
			panic("variable modulus must be non-zero")
		}
		return
	}
	// enforce modulus >= 1 in-circuit. The limbs are range checked first so that
	// summing them cannot wrap the native modulus: every limb is then bounded by
	// 2^BitsPerLimb and the number of limbs is small. We mirror the overflow
	// guard of [Field.IsZero] and fall back to a per-limb check in the (not
	// currently reachable) case where the sum would not fit.
	f.enforceWidthConditional(modulus)
	// the assertion is idempotent, so emit it only once per distinct modulus.
	// [Field.ModExp] in particular routes every intermediate multiplication
	// through [Field.ModMul] with the same modulus element.
	if key, ok := f.modulusKey(modulus); ok {
		if _, done := f.checkedModuli[key]; done {
			return
		}
		f.checkedModuli[key] = struct{}{}
	}
	// When T's emulation modulus p is strictly smaller than 2^BitLen-1 (e.g. a
	// prime field), limb range checks alone allow a witness modulus in
	// (p, 2^BitLen), which would wrap in [Field.assertLessThanModulus] and
	// modulus == 1 checks. Enforce modulus <= p explicitly; for all-ones moduli
	// 2^N-1 the limb width check already guarantees modulus <= 2^N-1.
	if !f.isAllOnesModulus() {
		f.AssertIsLessOrEqual(modulus, f.Modulus())
	}
	if len(modulus.Limbs)-1 > int(f.maxOverflow()) {
		isZero := f.api.IsZero(modulus.Limbs[0])
		for i := 1; i < len(modulus.Limbs); i++ {
			isZero = f.api.Mul(isZero, f.api.IsZero(modulus.Limbs[i]))
		}
		f.api.AssertIsEqual(isZero, 0)
		return
	}
	limbSum := modulus.Limbs[0]
	for i := 1; i < len(modulus.Limbs); i++ {
		limbSum = f.api.Add(limbSum, modulus.Limbs[i])
	}
	f.api.AssertIsDifferent(limbSum, 0)
}

// modulusKey returns a key identifying the limbs of e, for memoizing the
// non-zero assertion of [Field.checkModulus]. It returns false when some limb is
// not a compiler variable with a hash code, in which case we cannot memoize and
// the caller must emit the assertion.
func (f *Field[T]) modulusKey(e *Element[T]) (string, bool) {
	var sb strings.Builder
	for i := range e.Limbs {
		h, ok := e.Limbs[i].(interface{ HashCode() [16]byte })
		if !ok {
			return "", false
		}
		hc := h.HashCode()
		sb.Write(hc[:])
	}
	return sb.String(), true
}

// assertLessThanModulus asserts that e < modulus as integers, where modulus is
// a runtime (variable) modulus. mulMod only range-checks the remainder limbs to
// the width of T's modulus, so without this assertion the remainder may be any
// representative r' ≡ a·b (mod modulus) with r' < 2^(nbLimbs·bpl) — in
// particular r' = (a·b mod modulus) + modulus, which is non-canonical and breaks
// callers that rely on a unique representative (MODEXP, CRT reconstruction, bit
// decomposition, comparisons).
//
// The remainder returned by mulMod has zero overflow, and modulus is required to
// have zero overflow (see [Field.checkModulus]), so both can be decomposed into
// bits directly. The bound is modulus−1, computed as a constant-modulus strict
// reduction (exact, no wraparound: modulus−1 < modulus ≤ T's modulus).
func (f *Field[T]) assertLessThanModulus(e, modulus *Element[T]) {
	// fast path for constant modulus and constant element: check directly.
	if cv, ok := f.constantValue(e); ok {
		if mv, ok2 := f.constantValue(modulus); ok2 {
			if cv.Cmp(mv) >= 0 {
				panic(fmt.Sprintf("remainder %s is not canonical: not less than modulus %s", cv, mv))
			}
			return
		}
	}
	// modulusMinusOne = modulus - 1, strictly reduced against T's modulus. Since
	// modulus <= Modulus() (enforced for constants in checkModulus) and
	// modulus >= 1, modulus-1 is exact (no wraparound).
	modulusMinusOne := f.ReduceStrict(f.Sub(modulus, f.One()))
	f.AssertIsLessOrEqual(e, modulusMinusOne)
}

// tableLookup performs a selection to retrieve table[idx] where idx is the
// value represented by bits (LSB first). Uses Lookup2 for efficiency.
// Assumes len(table) == 16 and len(bits) == 4.
func (f *Field[T]) tableLookup(table []*Element[T], bits []frontend.Variable) *Element[T] {
	if len(table) != 16 || len(bits) != 4 {
		panic("tableLookup requires table of size 16 and 4 bits")
	}
	// For 4 bits selecting from 16 elements:
	// - bits[0], bits[1] select within groups of 4
	// - bits[2], bits[3] select which group

	// First level: use bits[0], bits[1] to reduce 16 -> 4
	level1 := make([]*Element[T], 4)
	for i := 0; i < 4; i++ {
		level1[i] = f.Lookup2(bits[0], bits[1],
			table[4*i+0], table[4*i+1], table[4*i+2], table[4*i+3])
	}

	// Second level: use bits[2], bits[3] to reduce 4 -> 1
	return f.Lookup2(bits[2], bits[3], level1[0], level1[1], level1[2], level1[3])
}
