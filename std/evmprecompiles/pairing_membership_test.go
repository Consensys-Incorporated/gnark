package evmprecompiles

import (
	"errors"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/fields_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/fields_bn254"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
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

func TestECPairBLSIsOnG1OffCurveZeroY(t *testing.T) {
	var P bls12381.G1Affine
	P.X.SetOne() // (1, 0) is not on the curve
	if P.IsOnCurve() {
		t.Fatal("test point is on the curve")
	}
	assertUniqueMembershipBit(t, &blsIsOnG1MembershipCircuit{}, func(e int) frontend.Circuit {
		return &blsIsOnG1MembershipCircuit{P: sw_bls12381.NewG1Affine(P), Expected: e}
	}, 0)
}
