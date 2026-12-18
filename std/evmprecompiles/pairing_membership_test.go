package evmprecompiles

import (
	"errors"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	fp_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	fr_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	fp_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fp"
	fr_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/fields_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/fields_bn254"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	limbs "github.com/consensys/gnark/std/internal/limbcomposition"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test"
)

// The membership gadgets [ECPairIsOnG2], [ECPairBLSIsOnG2] and
// [ECPairBLSIsOnG1] must, for every input, admit exactly one satisfying value
// of the expected bit, and it must match the EVM precompile:
//   - (0,0) encodes the point at infinity, which is a valid input: 1;
//   - an off-curve point is rejected: 0.
//
// The tests below exercise inputs on which the subgroup check divides by zero:
// the point at infinity (0/0) and off-curve points with y = 0 (doubling
// divides by 2y = 0). They also replace the E2 division hint by one that
// returns a nonzero value for 0/0, since the circuit must not depend on the
// value the default hint happens to return.

type bnIsOnG2MembershipCircuit struct {
	Q        sw_bn254.G2Affine
	Expected frontend.Variable
}

func (c *bnIsOnG2MembershipCircuit) Define(api frontend.API) error {
	return ECPairIsOnG2(api, &c.Q, c.Expected)
}

type blsIsOnG2MembershipCircuit struct {
	Q        sw_bls12381.G2Affine
	Expected frontend.Variable
}

func (c *blsIsOnG2MembershipCircuit) Define(api frontend.API) error {
	return ECPairBLSIsOnG2(api, &c.Q, c.Expected)
}

type blsIsOnG1MembershipCircuit struct {
	P        sw_bls12381.G1Affine
	Expected frontend.Variable
}

func (c *blsIsOnG1MembershipCircuit) Define(api frontend.API) error {
	return ECPairBLSIsOnG1(api, &c.P, c.Expected)
}

// assertUniqueMembershipBit checks that the circuit is satisfiable for
// expected = want and unsatisfiable for expected = 1 - want.
func assertUniqueMembershipBit(t *testing.T, placeholder frontend.Circuit, assign func(expected int) frontend.Circuit, want int, opts ...test.TestEngineOption) {
	t.Helper()
	field := ecc.BN254.ScalarField()
	if err := test.IsSolved(placeholder, assign(want), field, opts...); err != nil {
		t.Errorf("expected=%d (correct answer) not satisfiable: %v", want, err)
	}
	if err := test.IsSolved(placeholder, assign(1-want), field, opts...); err == nil {
		t.Errorf("expected=%d (wrong answer) satisfiable", 1-want)
	}
}

// findDivE2Hint returns the ID of the E2 division hint registered by the
// given fields package.
func findDivE2Hint(t *testing.T, hints []solver.Hint, pkg string) solver.HintID {
	t.Helper()
	name := "github.com/consensys/gnark/std/algebra/emulated/" + pkg + ".divE2Hint"
	for _, h := range hints {
		if solver.GetHintName(h) == name {
			return solver.GetHintID(h)
		}
	}
	t.Fatalf("hint %s not found", name)
	return 0
}

// divE2NonzeroOnZeroByZero returns an E2 division hint that returns 1 for 0/0
// and the quotient otherwise.
func divE2NonzeroOnZeroByZero(div func(x0, x1, y0, y1 *big.Int) (*big.Int, *big.Int)) solver.Hint {
	return func(_ *big.Int, in, out []*big.Int) error {
		return emulated.UnwrapHint(in, out, func(p *big.Int, e, o []*big.Int) error {
			if new(big.Int).Mod(e[0], p).Sign() == 0 && new(big.Int).Mod(e[1], p).Sign() == 0 &&
				new(big.Int).Mod(e[2], p).Sign() == 0 && new(big.Int).Mod(e[3], p).Sign() == 0 {
				o[0].SetInt64(1)
				o[1].SetInt64(0)
				return nil
			}
			c0, c1 := div(e[0], e[1], e[2], e[3])
			o[0].Set(c0)
			o[1].Set(c1)
			return nil
		})
	}
}

// divE2StrictNonzeroDenominator returns an E2 division hint that fails when
// the denominator is zero. A circuit that solves with it never takes an E2
// division with a zero denominator, so all its slopes are uniquely determined.
func divE2StrictNonzeroDenominator(div func(x0, x1, y0, y1 *big.Int) (*big.Int, *big.Int)) solver.Hint {
	return func(_ *big.Int, in, out []*big.Int) error {
		return emulated.UnwrapHint(in, out, func(p *big.Int, e, o []*big.Int) error {
			if new(big.Int).Mod(e[2], p).Sign() == 0 && new(big.Int).Mod(e[3], p).Sign() == 0 {
				return errors.New("E2 division by zero")
			}
			c0, c1 := div(e[0], e[1], e[2], e[3])
			o[0].Set(c0)
			o[1].Set(c1)
			return nil
		})
	}
}

func bnDivE2(x0, x1, y0, y1 *big.Int) (*big.Int, *big.Int) {
	var a, b bn254.E2
	a.A0.SetBigInt(x0)
	a.A1.SetBigInt(x1)
	b.A0.SetBigInt(y0)
	b.A1.SetBigInt(y1)
	b.Inverse(&b).Mul(&b, &a)
	return b.A0.BigInt(new(big.Int)), b.A1.BigInt(new(big.Int))
}

func blsDivE2(x0, x1, y0, y1 *big.Int) (*big.Int, *big.Int) {
	var a, b bls12381.E2
	a.A0.SetBigInt(x0)
	a.A1.SetBigInt(x1)
	b.A0.SetBigInt(y0)
	b.A1.SetBigInt(y1)
	b.Inverse(&b).Mul(&b, &a)
	return b.A0.BigInt(new(big.Int)), b.A1.BigInt(new(big.Int))
}

func TestECPairIsOnG2Infinity(t *testing.T) {
	assign := func(e int) frontend.Circuit {
		return &bnIsOnG2MembershipCircuit{Q: sw_bn254.NewG2Affine(bn254.G2Affine{}), Expected: e}
	}
	t.Run("default hints", func(t *testing.T) {
		assertUniqueMembershipBit(t, &bnIsOnG2MembershipCircuit{}, assign, 1)
	})
	t.Run("nonzero 0/0 hint", func(t *testing.T) {
		id := findDivE2Hint(t, fields_bn254.GetHints(), "fields_bn254")
		assertUniqueMembershipBit(t, &bnIsOnG2MembershipCircuit{}, assign, 1,
			test.WithReplacementHint(id, divE2NonzeroOnZeroByZero(bnDivE2)))
	})
	t.Run("strict division hint", func(t *testing.T) {
		id := findDivE2Hint(t, fields_bn254.GetHints(), "fields_bn254")
		assertUniqueMembershipBit(t, &bnIsOnG2MembershipCircuit{}, assign, 1,
			test.WithReplacementHint(id, divE2StrictNonzeroDenominator(bnDivE2)))
	})
}

func TestECPairBLSIsOnG2Infinity(t *testing.T) {
	assign := func(e int) frontend.Circuit {
		return &blsIsOnG2MembershipCircuit{Q: sw_bls12381.NewG2Affine(bls12381.G2Affine{}), Expected: e}
	}
	t.Run("default hints", func(t *testing.T) {
		assertUniqueMembershipBit(t, &blsIsOnG2MembershipCircuit{}, assign, 1)
	})
	t.Run("nonzero 0/0 hint", func(t *testing.T) {
		id := findDivE2Hint(t, fields_bls12381.GetHints(), "fields_bls12381")
		assertUniqueMembershipBit(t, &blsIsOnG2MembershipCircuit{}, assign, 1,
			test.WithReplacementHint(id, divE2NonzeroOnZeroByZero(blsDivE2)))
	})
	t.Run("strict division hint", func(t *testing.T) {
		id := findDivE2Hint(t, fields_bls12381.GetHints(), "fields_bls12381")
		assertUniqueMembershipBit(t, &blsIsOnG2MembershipCircuit{}, assign, 1,
			test.WithReplacementHint(id, divE2StrictNonzeroDenominator(blsDivE2)))
	})
}

func TestECPairIsOnG2OffCurveZeroY(t *testing.T) {
	var Q bn254.G2Affine
	Q.X.SetOne() // (1, 0) is not on the twist
	if Q.IsOnCurve() {
		t.Fatal("test point is on the twist")
	}
	assertUniqueMembershipBit(t, &bnIsOnG2MembershipCircuit{}, func(e int) frontend.Circuit {
		return &bnIsOnG2MembershipCircuit{Q: sw_bn254.NewG2Affine(Q), Expected: e}
	}, 0, test.WithReplacementHint(findDivE2Hint(t, fields_bn254.GetHints(), "fields_bn254"), divE2StrictNonzeroDenominator(bnDivE2)))
}

func mulNaiveBNG2(Q *bn254.G2Affine, k *big.Int) bn254.G2Affine {
	var acc, base bn254.G2Jac
	base.FromAffine(Q)
	acc.X.SetOne()
	acc.Y.SetOne() // Z = 0: infinity
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc.DoubleAssign()
		if k.Bit(i) == 1 {
			acc.AddAssign(&base)
		}
	}
	var out bn254.G2Affine
	out.FromJacobian(&acc)
	return out
}

func bnG2TorsionPoint(t *testing.T, primeOrder int64) bn254.G2Affine {
	t.Helper()
	p := fp_bn254.Modulus()
	r := fr_bn254.Modulus()
	h2 := new(big.Int).Sub(new(big.Int).Lsh(p, 1), r) // 2p - r
	pBig := big.NewInt(primeOrder)
	cofactor := new(big.Int).Mul(r, h2)
	for new(big.Int).Mod(cofactor, pBig).Sign() == 0 {
		cofactor.Div(cofactor, pBig)
	}
	// b = 3 / (9 + u)
	var bTwist, three, ninePlusU bn254.E2
	ninePlusU.A0.SetUint64(9)
	ninePlusU.A1.SetUint64(1)
	three.A0.SetUint64(3)
	bTwist.Div(&three, &ninePlusU)
	for x := uint64(1); x < 1000; x++ {
		var xe, y2, y bn254.E2
		xe.A0.SetUint64(x)
		xe.A1.SetUint64(1)
		y2.Square(&xe).Mul(&y2, &xe).Add(&y2, &bTwist)
		if y2.Legendre() != 1 {
			continue
		}
		y.Sqrt(&y2)
		pt := bn254.G2Affine{X: xe, Y: y}
		if !pt.IsOnCurve() {
			t.Fatal("constructed twist point not on curve")
		}
		q := mulNaiveBNG2(&pt, cofactor)
		if q.IsInfinity() {
			continue
		}
		for range 8 {
			next := mulNaiveBNG2(&q, pBig)
			if next.IsInfinity() {
				return q
			}
			q = next
		}
		t.Fatalf("point failed to reach order %d", primeOrder)
	}
	t.Fatalf("failed to find BN254 G2 point of order %d", primeOrder)
	return bn254.G2Affine{}
}

func TestECPairIsOnG2SmallTorsion(t *testing.T) {
	q10069 := bnG2TorsionPoint(t, 10069)
	if !q10069.IsOnCurve() || q10069.IsInSubGroup() {
		t.Fatal("expected on-twist off-subgroup order-10069 point")
	}
	assign := func(e int) frontend.Circuit {
		return &bnIsOnG2MembershipCircuit{Q: sw_bn254.NewG2Affine(q10069), Expected: e}
	}
	id := findDivE2Hint(t, fields_bn254.GetHints(), "fields_bn254")
	t.Run("default hints", func(t *testing.T) {
		assertUniqueMembershipBit(t, &bnIsOnG2MembershipCircuit{}, assign, 0)
	})
	t.Run("nonzero 0/0 hint", func(t *testing.T) {
		assertUniqueMembershipBit(t, &bnIsOnG2MembershipCircuit{}, assign, 0,
			test.WithReplacementHint(id, divE2NonzeroOnZeroByZero(bnDivE2)))
	})
	t.Run("strict division hint", func(t *testing.T) {
		assertUniqueMembershipBit(t, &bnIsOnG2MembershipCircuit{}, assign, 0,
			test.WithReplacementHint(id, divE2StrictNonzeroDenominator(bnDivE2)))
	})
}

func TestECPairBLSIsOnG2OffCurveZeroY(t *testing.T) {
	var Q bls12381.G2Affine
	Q.X.SetOne() // (1, 0) is not on the twist
	if Q.IsOnCurve() {
		t.Fatal("test point is on the twist")
	}
	assertUniqueMembershipBit(t, &blsIsOnG2MembershipCircuit{}, func(e int) frontend.Circuit {
		return &blsIsOnG2MembershipCircuit{Q: sw_bls12381.NewG2Affine(Q), Expected: e}
	}, 0, test.WithReplacementHint(findDivE2Hint(t, fields_bls12381.GetHints(), "fields_bls12381"), divE2StrictNonzeroDenominator(blsDivE2)))
}

func mulNaiveBLSG2(Q *bls12381.G2Affine, k *big.Int) bls12381.G2Affine {
	var acc, base bls12381.G2Jac
	base.FromAffine(Q)
	acc.X.SetOne()
	acc.Y.SetOne() // Z = 0: infinity
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc.DoubleAssign()
		if k.Bit(i) == 1 {
			acc.AddAssign(&base)
		}
	}
	var out bls12381.G2Affine
	out.FromJacobian(&acc)
	return out
}

func blsG2TorsionPoint(t *testing.T, primeOrder int64) bls12381.G2Affine {
	t.Helper()
	x0, _ := new(big.Int).SetString("-d201000000010000", 16)
	xPow := func(k int64) *big.Int { return new(big.Int).Exp(x0, big.NewInt(k), nil) }
	mulC := func(c int64, v *big.Int) *big.Int { return new(big.Int).Mul(big.NewInt(c), v) }
	h2 := new(big.Int).Set(xPow(8))
	h2.Sub(h2, mulC(4, xPow(7)))
	h2.Add(h2, mulC(5, xPow(6)))
	h2.Sub(h2, mulC(4, xPow(4)))
	h2.Add(h2, mulC(6, xPow(3)))
	h2.Sub(h2, mulC(4, xPow(2)))
	h2.Sub(h2, mulC(4, x0))
	h2.Add(h2, big.NewInt(13))
	h2.Div(h2, big.NewInt(9))
	// Strip all powers of primeOrder from #E'(Fp²) = r·h₂ so multiplying by the
	// prime-to-primeOrder part projects onto the primeOrder-Sylow subgroup
	// regardless of whether it is cyclic or rank 2.
	pBig := big.NewInt(primeOrder)
	cofactor := new(big.Int).Mul(fr_bls12381.Modulus(), h2)
	for new(big.Int).Mod(cofactor, pBig).Sign() == 0 {
		cofactor.Div(cofactor, pBig)
	}
	var bTwist bls12381.E2
	bTwist.A0.SetUint64(4)
	bTwist.A1.SetUint64(4)
	for x := uint64(1); x < 1000; x++ {
		var xe, y2, y bls12381.E2
		xe.A0.SetUint64(x)
		xe.A1.SetUint64(1)
		y2.Square(&xe).Mul(&y2, &xe).Add(&y2, &bTwist)
		if y2.Legendre() != 1 {
			continue
		}
		y.Sqrt(&y2)
		p := bls12381.G2Affine{X: xe, Y: y}
		if !p.IsOnCurve() {
			t.Fatal("constructed twist point not on curve")
		}
		q := mulNaiveBLSG2(&p, cofactor)
		if q.IsInfinity() {
			continue
		}
		for range 8 {
			next := mulNaiveBLSG2(&q, pBig)
			if next.IsInfinity() {
				return q
			}
			q = next
		}
		t.Fatalf("point failed to reach order %d", primeOrder)
	}
	t.Fatalf("failed to find BLS12-381 G2 point of order %d", primeOrder)
	return bls12381.G2Affine{}
}

func TestECPairBLSIsOnG2SmallTorsion(t *testing.T) {
	q13 := blsG2TorsionPoint(t, 13)
	if !q13.IsOnCurve() || q13.IsInSubGroup() {
		t.Fatal("expected on-twist off-subgroup order-13 point")
	}
	assign := func(e int) frontend.Circuit {
		return &blsIsOnG2MembershipCircuit{Q: sw_bls12381.NewG2Affine(q13), Expected: e}
	}
	id := findDivE2Hint(t, fields_bls12381.GetHints(), "fields_bls12381")
	t.Run("default hints", func(t *testing.T) {
		assertUniqueMembershipBit(t, &blsIsOnG2MembershipCircuit{}, assign, 0)
	})
	t.Run("nonzero 0/0 hint", func(t *testing.T) {
		assertUniqueMembershipBit(t, &blsIsOnG2MembershipCircuit{}, assign, 0,
			test.WithReplacementHint(id, divE2NonzeroOnZeroByZero(blsDivE2)))
	})
	t.Run("strict division hint", func(t *testing.T) {
		assertUniqueMembershipBit(t, &blsIsOnG2MembershipCircuit{}, assign, 0,
			test.WithReplacementHint(id, divE2StrictNonzeroDenominator(blsDivE2)))
	})
}

// divNonzeroOnZeroByZero wraps emulated.DivHint and returns 1 when both
// numerator and denominator vanish modulo p, instead of failing on zero
// denominator. (Note: the default emulated.DivHint already fails on any zero
// denominator, so running with default hints acts as the strict-division check
// for base-field divisions.)
func divNonzeroOnZeroByZero(mod *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) >= 4 {
		nbBits := uint(inputs[0].Uint64())
		nbLimbs := int(inputs[1].Int64())
		nbDenomLimbs := int(inputs[2].Int64())
		nbNomLimbs := int(inputs[3].Int64())
		if len(inputs[4:]) == nbLimbs+nbNomLimbs+nbDenomLimbs {
			p, nom, denom := new(big.Int), new(big.Int), new(big.Int)
			if err := limbs.Recompose(inputs[4:4+nbLimbs], nbBits, p); err == nil {
				if err := limbs.Recompose(inputs[4+nbLimbs:4+nbLimbs+nbNomLimbs], nbBits, nom); err == nil {
					if err := limbs.Recompose(inputs[4+nbLimbs+nbNomLimbs:], nbBits, denom); err == nil {
						if new(big.Int).Mod(nom, p).Sign() == 0 && new(big.Int).Mod(denom, p).Sign() == 0 {
							for i := range outputs {
								outputs[i].SetInt64(0)
							}
							outputs[0].SetInt64(1)
							return nil
						}
					}
				}
			}
		}
	}
	return emulated.DivHint(mod, inputs, outputs)
}

func mulNaiveBLSG1(P *bls12381.G1Affine, k *big.Int) bls12381.G1Affine {
	var acc, base bls12381.G1Jac
	base.FromAffine(P)
	acc.X.SetOne()
	acc.Y.SetOne() // Z = 0: infinity
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc.DoubleAssign()
		if k.Bit(i) == 1 {
			acc.AddAssign(&base)
		}
	}
	var out bls12381.G1Affine
	out.FromJacobian(&acc)
	return out
}

func blsG1TorsionPoint(t *testing.T, order int64) bls12381.G1Affine {
	t.Helper()
	x0, _ := new(big.Int).SetString("-d201000000010000", 16)
	// E(Fp) ≅ Z_r × Z_n × Z_{3n} with n = |x₀-1|/3, so the group exponent is r·|x₀-1|.
	exp := new(big.Int).Abs(new(big.Int).Sub(x0, big.NewInt(1)))
	exp.Mul(exp, fr_bls12381.Modulus())
	if new(big.Int).Mod(exp, big.NewInt(order)).Sign() != 0 {
		t.Fatalf("order %d does not divide exponent of E(Fp)", order)
	}
	cofactor := new(big.Int).Div(exp, big.NewInt(order))
	four := new(fp_bls12381.Element).SetUint64(4)
	for x := uint64(1); x < 1000; x++ {
		var xe, y2, y fp_bls12381.Element
		xe.SetUint64(x)
		y2.Square(&xe).Mul(&y2, &xe).Add(&y2, four)
		if y2.Legendre() != 1 {
			continue
		}
		y.Sqrt(&y2)
		p := bls12381.G1Affine{X: xe, Y: y}
		q := mulNaiveBLSG1(&p, cofactor)
		if !q.IsInfinity() {
			chk := mulNaiveBLSG1(&q, big.NewInt(order))
			if !chk.IsInfinity() {
				t.Fatalf("constructed point does not have order %d", order)
			}
			return q
		}
	}
	t.Fatalf("failed to find BLS12-381 G1 point of order %d", order)
	return bls12381.G1Affine{}
}

func TestECPairBLSIsOnG1Infinity(t *testing.T) {
	assign := func(e int) frontend.Circuit {
		return &blsIsOnG1MembershipCircuit{P: sw_bls12381.NewG1Affine(bls12381.G1Affine{}), Expected: e}
	}
	t.Run("default strict hints", func(t *testing.T) {
		assertUniqueMembershipBit(t, &blsIsOnG1MembershipCircuit{}, assign, 1)
	})
	t.Run("nonzero 0/0 hint", func(t *testing.T) {
		assertUniqueMembershipBit(t, &blsIsOnG1MembershipCircuit{}, assign, 1,
			test.WithReplacementHint(solver.GetHintID(emulated.DivHint), divNonzeroOnZeroByZero))
	})
}

func TestECPairBLSIsOnG1OffCurveZeroY(t *testing.T) {
	var P bls12381.G1Affine
	P.X.SetOne() // (1, 0) is not on the curve
	if P.IsOnCurve() {
		t.Fatal("test point is on the curve")
	}
	assign := func(e int) frontend.Circuit {
		return &blsIsOnG1MembershipCircuit{P: sw_bls12381.NewG1Affine(P), Expected: e}
	}
	t.Run("default strict hints", func(t *testing.T) {
		assertUniqueMembershipBit(t, &blsIsOnG1MembershipCircuit{}, assign, 0)
	})
	t.Run("nonzero 0/0 hint", func(t *testing.T) {
		assertUniqueMembershipBit(t, &blsIsOnG1MembershipCircuit{}, assign, 0,
			test.WithReplacementHint(solver.GetHintID(emulated.DivHint), divNonzeroOnZeroByZero))
	})
}

func TestECPairBLSIsOnG1SmallTorsion(t *testing.T) {
	var t3pos, t3neg bls12381.G1Affine
	t3pos.Y.SetUint64(2) // (0, 2): order 3
	t3neg.Neg(&t3pos)    // (0, -2): order 3
	t11 := blsG1TorsionPoint(t, 11)

	cases := []struct {
		name string
		p    bls12381.G1Affine
	}{
		{"order3_pos", t3pos},
		{"order3_neg", t3neg},
		{"order11", t11},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.p.IsOnCurve() || tc.p.IsInSubGroup() {
				t.Fatalf("%s: expected on-curve off-subgroup point", tc.name)
			}
			assign := func(e int) frontend.Circuit {
				return &blsIsOnG1MembershipCircuit{P: sw_bls12381.NewG1Affine(tc.p), Expected: e}
			}
			t.Run("default strict hints", func(t *testing.T) {
				assertUniqueMembershipBit(t, &blsIsOnG1MembershipCircuit{}, assign, 0)
			})
			t.Run("nonzero 0/0 hint", func(t *testing.T) {
				assertUniqueMembershipBit(t, &blsIsOnG1MembershipCircuit{}, assign, 0,
					test.WithReplacementHint(solver.GetHintID(emulated.DivHint), divNonzeroOnZeroByZero))
			})
		})
	}
}
