package plonk

import (
	"math/big"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	plonk_bn254 "github.com/consensys/gnark/backend/plonk/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test"
)

// TestFoldedHIsOnCurve is the regression test for the sum
// foldedH = [ζⁿ⁺²]H₁ + [ζ²⁽ⁿ⁺²⁾]H₂ + H₀ in PrepareVerification.
//
// With H₀ = H₁ = H₂ = (0,0), which AssertIsOnG1 accepts as the point at
// infinity, the MSM returns (0,0) and the last sum is (0,0) + (0,0), which the
// incomplete Curve.Add does not handle. foldedH then goes into the
// linearised-digest MSM without a subgroup check, which requires on-curve
// inputs.
//
// The test runs the verifier on such a proof with a replaced slope hint and
// records every point given to the scalar-multiplication hint. It fails if any
// recorded point is neither on the curve nor (0,0).
func TestFoldedHIsOnCurve(t *testing.T) {
	assert := test.NewAssert(t)
	innerCcs, innerVK, innerWitness, innerProof := getInnerWoCommit(assert, ecc.BN254.ScalarField(), ecc.BN254.ScalarField())
	proof, ok := innerProof.(*plonk_bn254.Proof)
	assert.True(ok, "expected *plonk_bn254.Proof, got %T", innerProof)
	mutated := *proof
	for i := range mutated.H {
		mutated.H[i].SetInfinity() // (0,0)
	}

	circuitVk, err := ValueOfVerifyingKeyFixed[sw_bn254.ScalarField, sw_bn254.G1Affine, sw_bn254.G2Affine](innerVK)
	assert.NoError(err)
	circuitWitness, err := ValueOfWitness[sw_bn254.ScalarField](innerWitness)
	assert.NoError(err)
	circuitProof, err := ValueOfProof[sw_bn254.ScalarField, sw_bn254.G1Affine, sw_bn254.G2Affine](&mutated)
	assert.NoError(err)

	outerCircuit := &OuterCircuit[sw_bn254.ScalarField, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl]{
		InnerWitness: PlaceholderWitness[sw_bn254.ScalarField](innerCcs),
		Proof:        PlaceholderProof[sw_bn254.ScalarField, sw_bn254.G1Affine, sw_bn254.G2Affine](innerCcs),
		VerifyingKey: circuitVk,
	}
	outerAssignment := &OuterCircuit[sw_bn254.ScalarField, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl]{
		InnerWitness: circuitWitness,
		Proof:        circuitProof,
	}

	slope := &freeSlope{u: big.NewInt(5)}
	rec := &scalarMulInputs{inner: swEmulatedHint(t, "scalarMulHint")}
	// The proof is invalid, so the verifier must reject it either way. The
	// error is not what is tested here.
	err = test.IsSolved(outerCircuit, outerAssignment, ecc.BN254.ScalarField(),
		test.WithReplacementHint(solver.GetHintID(swEmulatedHint(t, "ratioHint")), slope.hint),
		test.WithReplacementHint(solver.GetHintID(rec.inner), rec.hint))
	assert.Error(err, "the mutated proof must be rejected")

	freeSlopes := slope.freeCount()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	assert.True(len(rec.points) > 0, "no scalar multiplication hint was called")
	for _, p := range rec.points {
		if !p.IsInfinity() && !p.IsOnCurve() {
			t.Errorf("off-curve point (%s, %s) reached a scalar multiplication (%d free slopes set to %s)",
				p.X.String(), p.Y.String(), freeSlopes, slope.u)
		}
	}
}

func swEmulatedHint(t *testing.T, name string) solver.Hint {
	t.Helper()
	for _, h := range sw_emulated.GetHints() {
		if solver.GetHintName(h) == "github.com/consensys/gnark/std/algebra/emulated/sw_emulated."+name {
			return h
		}
	}
	t.Fatalf("hint %s not found", name)
	return nil
}

// freeSlope computes num/den like the default slope hint, except that it
// returns u when num ≡ den ≡ 0 (the slope is not constrained).
type freeSlope struct {
	mu   sync.Mutex
	u    *big.Int
	free int
}

func (s *freeSlope) freeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.free
}

func (s *freeSlope) hint(_ *big.Int, in, out []*big.Int) error {
	return emulated.UnwrapHint(in, out, func(p *big.Int, ein, eout []*big.Int) error {
		num := new(big.Int).Mod(ein[0], p)
		den := new(big.Int).Mod(ein[1], p)
		if den.Sign() != 0 {
			eout[0].Mul(num, den.ModInverse(den, p)).Mod(eout[0], p)
			return nil
		}
		eout[0].SetUint64(0)
		if num.Sign() == 0 {
			s.mu.Lock()
			eout[0].Set(s.u)
			s.free++
			s.mu.Unlock()
		}
		return nil
	})
}

// scalarMulInputs records the input point of every call to the
// scalar-multiplication hint and then runs the hint.
type scalarMulInputs struct {
	inner  solver.Hint
	mu     sync.Mutex
	points []bn254.G1Affine
}

func (r *scalarMulInputs) hint(field *big.Int, in, out []*big.Int) error {
	err := emulated.UnwrapHintContext(field, in, out, func(hc emulated.HintContext) error {
		base, _ := hc.InputsOutputs(hc.EmulatedModuli()[0])
		var p bn254.G1Affine
		p.X.SetBigInt(base[0])
		p.Y.SetBigInt(base[1])
		r.mu.Lock()
		r.points = append(r.points, p)
		r.mu.Unlock()
		return nil
	})
	if err != nil {
		return err
	}
	return r.inner(field, in, out)
}
