package sw_bls12381

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	fr_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/algopts"
	"github.com/consensys/gnark/std/algebra/emulated/fields_bls12381"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test"
)

type mulG2Circuit struct {
	In, Res G2Affine
	S       Scalar

	incompleteArithmetic bool
	skipGeneric          bool
}

func (c *mulG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	opts := []algopts.AlgebraOption{}
	if c.incompleteArithmetic {
		opts = append(opts, algopts.WithIncompleteArithmetic())
	}
	res1 := g2.ScalarMul(&c.In, &c.S, opts...)
	g2.AssertIsEqual(res1, &c.Res)
	if !c.skipGeneric {
		res2 := g2.scalarMulGeneric(&c.In, &c.S)
		g2.AssertIsEqual(res2, &c.Res)
	}
	return nil
}

func TestScalarMulG2TestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	var r fr_bls12381.Element
	_, _ = r.SetRandom()
	s := new(big.Int)
	r.BigInt(s)
	var res bls12381.G2Affine
	_, _, _, gen := bls12381.Generators()
	res.ScalarMultiplication(&gen, s)

	witness := mulG2Circuit{
		In:  NewG2Affine(gen),
		S:   NewScalar(r),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&mulG2Circuit{}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err)
}

func TestScalarMulG2EdgeCases(t *testing.T) {
	_, _, _, gen := bls12381.Generators()
	var zero, negGen, sevenGen bls12381.G2Affine
	negGen.Neg(&gen)
	sevenGen.ScalarMultiplication(&gen, big.NewInt(7))

	testCases := []struct {
		name                 string
		point                bls12381.G2Affine
		scalar               *big.Int
		expected             bls12381.G2Affine
		incompleteArithmetic bool
	}{
		{name: "zero-scalar", point: gen, scalar: big.NewInt(0), expected: zero},
		{name: "one", point: gen, scalar: big.NewInt(1), expected: gen},
		{name: "minus-one", point: gen, scalar: big.NewInt(-1), expected: negGen},
		{name: "zero-point", point: zero, scalar: big.NewInt(7), expected: zero},
		{name: "incomplete-option", point: gen, scalar: big.NewInt(7), expected: sevenGen, incompleteArithmetic: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert := test.NewAssert(t)
			circuit := mulG2Circuit{
				incompleteArithmetic: tc.incompleteArithmetic,
				skipGeneric:          true,
			}
			witness := mulG2Circuit{
				In:                   NewG2Affine(tc.point),
				S:                    emulated.ValueOf[ScalarField](tc.scalar),
				Res:                  NewG2Affine(tc.expected),
				incompleteArithmetic: tc.incompleteArithmetic,
				skipGeneric:          true,
			}
			err := test.IsSolved(&circuit, &witness, ecc.BN254.ScalarField())
			assert.NoError(err)
		})
	}
}

type scalarMulConstG2Circuit struct {
	S   Scalar
	Res G2Affine

	px0, px1 *big.Int
	py0, py1 *big.Int
}

func (c *scalarMulConstG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	P := G2Affine{P: g2AffP{
		X: fields_bls12381.E2{
			A0: emulated.ValueOf[BaseField](c.px0),
			A1: emulated.ValueOf[BaseField](c.px1),
		},
		Y: fields_bls12381.E2{
			A0: emulated.ValueOf[BaseField](c.py0),
			A1: emulated.ValueOf[BaseField](c.py1),
		},
	}}
	res := g2.ScalarMul(&P, &c.S)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestScalarMulConstG2Comb(t *testing.T) {
	assert := test.NewAssert(t)
	_, _, _, gen := bls12381.Generators()
	var P bls12381.G2Affine
	P.ScalarMultiplication(&gen, big.NewInt(12345))
	px0, px1 := P.X.A0.BigInt(new(big.Int)), P.X.A1.BigInt(new(big.Int))
	py0, py1 := P.Y.A0.BigInt(new(big.Int)), P.Y.A1.BigInt(new(big.Int))
	r := fr_bls12381.Modulus()
	scalars := []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		big.NewInt(2),
		big.NewInt(3),
		new(big.Int).Sub(r, big.NewInt(1)),
		new(big.Int).Sub(r, big.NewInt(2)),
		new(big.Int).Lsh(big.NewInt(1), 128),
	}
	for _, s := range scalars {
		var S bls12381.G2Affine
		S.ScalarMultiplication(&P, s)
		circuit := scalarMulConstG2Circuit{px0: px0, px1: px1, py0: py0, py1: py1}
		witness := scalarMulConstG2Circuit{
			px0: px0, px1: px1, py0: py0, py1: py1,
			S:   emulated.ValueOf[ScalarField](s),
			Res: NewG2Affine(S),
		}
		err := test.IsSolved(&circuit, &witness, ecc.BN254.ScalarField())
		assert.NoError(err, "s=%s", s.String())
	}
}

type addG2Circuit struct {
	In1, In2   G2Affine
	Res        G2Affine
	unifiedAdd bool // if true, use the unified addition method
}

func (c *addG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	var res *G2Affine
	if c.unifiedAdd {
		res = g2.AddUnified(&c.In1, &c.In2)
	} else {
		res = g2.add(&c.In1, &c.In2)
	}
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestAddG2TestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	_, in2 := randomG1G2Affines()
	var res bls12381.G2Affine
	res.Add(&in1, &in2)
	witness := addG2Circuit{
		In1: NewG2Affine(in1),
		In2: NewG2Affine(in2),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&addG2Circuit{unifiedAdd: false}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err, "expected success for random inputs")
}

func TestAddG2FailureCaseTestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	var res bls12381.G2Affine
	res.Double(&in1)
	witness := addG2Circuit{
		In1: NewG2Affine(in1),
		In2: NewG2Affine(in1),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&addG2Circuit{unifiedAdd: false}, &witness, ecc.BN254.ScalarField())
	// the add() function cannot handle identical inputs
	assert.Error(err, "expected solver error for identical inputs")
}

func TestAddG2UnifiedTestSolveAdd(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	_, in2 := randomG1G2Affines()
	var res bls12381.G2Affine
	res.Add(&in1, &in2)
	witness := addG2Circuit{
		In1: NewG2Affine(in1),
		In2: NewG2Affine(in2),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&addG2Circuit{unifiedAdd: true}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err)
}

func TestAddG2UnifiedTestSolveDbl(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	var res bls12381.G2Affine
	res.Double(&in1)
	witness := addG2Circuit{
		In1: NewG2Affine(in1),
		In2: NewG2Affine(in1),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&addG2Circuit{unifiedAdd: true}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err)
}

func TestAddG2UnifiedTestSolveEdgeCases(t *testing.T) {
	assert := test.NewAssert(t)
	_, p := randomG1G2Affines()
	var np, zero bls12381.G2Affine
	np.Neg(&p)
	zero.Sub(&p, &p)

	assert.Run(func(assert *test.Assert) {
		// p + (-p) == (0, 0)
		witness := addG2Circuit{
			In1: NewG2Affine(p),
			In2: NewG2Affine(np),
			Res: NewG2Affine(zero),
		}
		err := test.IsSolved(&addG2Circuit{unifiedAdd: true}, &witness, ecc.BN254.ScalarField())
		assert.NoError(err)
	}, "case=inverse")

	assert.Run(func(assert *test.Assert) {
		// (-p) + p == (0, 0)
		witness2 := addG2Circuit{
			In1: NewG2Affine(np),
			In2: NewG2Affine(p),
			Res: NewG2Affine(zero),
		}
		err := test.IsSolved(&addG2Circuit{unifiedAdd: true}, &witness2, ecc.BN254.ScalarField())
		assert.NoError(err)
	}, "case=inverse2")

	assert.Run(func(assert *test.Assert) {
		// p + (0, 0) == p
		witness3 := addG2Circuit{
			In1: NewG2Affine(p),
			In2: NewG2Affine(zero),
			Res: NewG2Affine(p),
		}
		err := test.IsSolved(&addG2Circuit{unifiedAdd: true}, &witness3, ecc.BN254.ScalarField())
		assert.NoError(err)
	}, "case=zero")

	assert.Run(func(assert *test.Assert) {
		// (0, 0) + p == p
		witness4 := addG2Circuit{
			In1: NewG2Affine(zero),
			In2: NewG2Affine(p),
			Res: NewG2Affine(p),
		}
		err := test.IsSolved(&addG2Circuit{unifiedAdd: true}, &witness4, ecc.BN254.ScalarField())
		assert.NoError(err)
	}, "case=zero2")

	assert.Run(func(assert *test.Assert) {
		// (0, 0) + (0, 0) == (0, 0)
		witness5 := addG2Circuit{
			In1: NewG2Affine(zero),
			In2: NewG2Affine(zero),
			Res: NewG2Affine(zero),
		}
		err5 := test.IsSolved(&addG2Circuit{unifiedAdd: true}, &witness5, ecc.BN254.ScalarField())
		assert.NoError(err5)
	}, "case=zero3")

	assert.Run(func(assert *test.Assert) {
		// j=0 cube-root edge case: Q = (ω²·P.X, -P.Y) with ω cube root of
		// unity ∈ Fp ⊂ Fp². Then y_P + y_Q = 0, P ≠ -Q (since ω² ≠ 1), and
		// the correct sum is finite. The old Brier–Joye AddUnified returned
		// ([0,0],[0,0]) — soundness break.
		var omegaSq fp.Element
		omegaSq.SetString("4002409555221667392624310435006688643935503118305586438271171395842971157480381377015405980053539358417135540939436")
		omegaSq.Square(&omegaSq)
		var Q bls12381.G2Affine
		Q.X.A0.Mul(&p.X.A0, &omegaSq)
		Q.X.A1.Mul(&p.X.A1, &omegaSq)
		Q.Y.A0.Neg(&p.Y.A0)
		Q.Y.A1.Neg(&p.Y.A1)
		var R bls12381.G2Affine
		R.Add(&p, &Q)
		assert.False(R.IsInfinity(), "expected finite sum")
		witness := addG2Circuit{
			In1: NewG2Affine(p),
			In2: NewG2Affine(Q),
			Res: NewG2Affine(R),
		}
		err := test.IsSolved(&addG2Circuit{unifiedAdd: true}, &witness, ecc.BN254.ScalarField())
		assert.NoError(err)
	}, "case=cubeRoot")

}

type doubleG2Circuit struct {
	In1 G2Affine
	Res G2Affine
}

func (c *doubleG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	res := g2.double(&c.In1)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestDoubleG2TestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	var res bls12381.G2Affine
	var in1Jac, resJac bls12381.G2Jac
	in1Jac.FromAffine(&in1)
	resJac.Double(&in1Jac)
	res.FromJacobian(&resJac)
	witness := doubleG2Circuit{
		In1: NewG2Affine(in1),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&doubleG2Circuit{}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err)
}

type doubleAndAddG2Circuit struct {
	In1, In2 G2Affine
	Res      G2Affine
}

func (c *doubleAndAddG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	res := g2.doubleAndAdd(&c.In1, &c.In2)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestDoubleAndAddG2TestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	_, in2 := randomG1G2Affines()
	var res bls12381.G2Affine
	res.Double(&in1).
		Add(&res, &in2)
	witness := doubleAndAddG2Circuit{
		In1: NewG2Affine(in1),
		In2: NewG2Affine(in2),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&doubleAndAddG2Circuit{}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err)
}

type scalarMulG2BySeedCircuit struct {
	In1 G2Affine
	Res G2Affine
}

func (c *scalarMulG2BySeedCircuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	res := g2.scalarMulBySeed(&c.In1)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestScalarMulG2BySeedTestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	var res bls12381.G2Affine
	x0, _ := new(big.Int).SetString("15132376222941642752", 10)
	res.ScalarMultiplication(&in1, x0).Neg(&res)
	witness := scalarMulG2BySeedCircuit{
		In1: NewG2Affine(in1),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&scalarMulG2BySeedCircuit{}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err)
}

type MultiScalarMulTest struct {
	Points  []G2Affine
	Scalars []Scalar
	Res     G2Affine
	opts    []algopts.AlgebraOption
}

func (c *MultiScalarMulTest) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	ps := make([]*G2Affine, len(c.Points))
	for i := range c.Points {
		ps[i] = &c.Points[i]
	}
	ss := make([]*Scalar, len(c.Scalars))
	for i := range c.Scalars {
		ss[i] = &c.Scalars[i]
	}
	res, err := g2.MultiScalarMul(ps, ss, c.opts...)
	if err != nil {
		return err
	}
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestMultiScalarMul(t *testing.T) {
	assert := test.NewAssert(t)
	nbLen := 4
	P := make([]bls12381.G2Affine, nbLen)
	S := make([]fr_bls12381.Element, nbLen)
	for i := 0; i < nbLen; i++ {
		S[i].SetRandom()
		P[i].ScalarMultiplicationBase(S[i].BigInt(new(big.Int)))
	}
	var res bls12381.G2Affine
	_, err := res.MultiExp(P, S, ecc.MultiExpConfig{})

	assert.NoError(err)
	cP := make([]G2Affine, len(P))
	for i := range cP {
		cP[i] = G2Affine{
			P: g2AffP{
				X: fields_bls12381.E2{A0: emulated.ValueOf[emulated.BLS12381Fp](P[i].X.A0), A1: emulated.ValueOf[emulated.BLS12381Fp](P[i].X.A1)},
				Y: fields_bls12381.E2{A0: emulated.ValueOf[emulated.BLS12381Fp](P[i].Y.A0), A1: emulated.ValueOf[emulated.BLS12381Fp](P[i].Y.A1)},
			},
			Lines: nil,
		}
	}
	cS := make([]Scalar, len(S))
	for i := range cS {
		cS[i] = emulated.ValueOf[emulated.BLS12381Fr](S[i])
	}
	assignment := MultiScalarMulTest{
		Points:  cP,
		Scalars: cS,
		Res: G2Affine{
			P: g2AffP{
				X: fields_bls12381.E2{A0: emulated.ValueOf[emulated.BLS12381Fp](res.X.A0), A1: emulated.ValueOf[emulated.BLS12381Fp](res.X.A1)},
				Y: fields_bls12381.E2{A0: emulated.ValueOf[emulated.BLS12381Fp](res.Y.A0), A1: emulated.ValueOf[emulated.BLS12381Fp](res.Y.A1)},
			},
			Lines: nil,
		},
	}
	err = test.IsSolved(&MultiScalarMulTest{
		Points:  make([]G2Affine, nbLen),
		Scalars: make([]Scalar, nbLen),
	}, &assignment, ecc.BN254.ScalarField())
	assert.NoError(err)
}

// bogusG2PreimageHint returns [2·s·c⁻¹ mod r]·Q instead of [s·c⁻¹ mod r]·Q — an
// on-curve point that is NOT a preimage of R = [s]Q under [c]. It passes the
// on-curve assertion but must fail the [c]S == R check, proving the subgroup
// binding is live and load-bearing (not vacuous).
func bogusG2PreimageHint(field *big.Int, inputs []*big.Int, outputs []*big.Int) error {
	return emulated.UnwrapHintContext(field, inputs, outputs, func(hc emulated.HintContext) error {
		moduli := hc.EmulatedModuli()
		baseModulus, scalarModulus := moduli[0], moduli[1]
		baseInputs, baseOutputs := hc.InputsOutputs(baseModulus)
		scalarInputs, _ := hc.InputsOutputs(scalarModulus)
		cInv := new(big.Int).ModInverse(g2CofactorClearingConstant, scalarModulus)
		if cInv == nil {
			return fmt.Errorf("not invertible")
		}
		m := new(big.Int).Mul(scalarInputs[0], cInv)
		m.Mul(m, big.NewInt(2)) // tamper: doubles the preimage
		m.Mod(m, scalarModulus)
		var Q bls12381.G2Affine
		Q.X.A0.SetBigInt(baseInputs[0])
		Q.X.A1.SetBigInt(baseInputs[1])
		Q.Y.A0.SetBigInt(baseInputs[2])
		Q.Y.A1.SetBigInt(baseInputs[3])
		Q.ScalarMultiplication(&Q, m)
		Q.X.A0.BigInt(baseOutputs[0])
		Q.X.A1.BigInt(baseOutputs[1])
		Q.Y.A0.BigInt(baseOutputs[2])
		Q.Y.A1.BigInt(baseOutputs[3])
		return nil
	})
}

// TestScalarMulG2SubgroupBindingLive checks that the [c]S == R subgroup binding
// (cofactor-torsion fix) is enforced: honest preimage solves; a wrong-but-on-curve
// preimage is rejected.
func TestScalarMulG2SubgroupBindingLive(t *testing.T) {
	assert := test.NewAssert(t)

	_, _, _, gen := bls12381.Generators()
	var pt, res bls12381.G2Affine
	pt.ScalarMultiplication(&gen, big.NewInt(12345))
	res.ScalarMultiplication(&pt, big.NewInt(7))

	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &mulG2Circuit{})
	assert.NoError(err)

	w := &mulG2Circuit{
		In:  NewG2Affine(pt),
		S:   emulated.ValueOf[ScalarField](7),
		Res: NewG2Affine(res),
	}
	fullw, err := frontend.NewWitness(w, ecc.BN254.ScalarField())
	assert.NoError(err)

	assert.NoError(ccs.IsSolved(fullw), "honest scalar-mul must solve")

	err = ccs.IsSolved(fullw, solver.OverrideHint(solver.GetHintID(scalarMulG2CofactorPreimageHint), bogusG2PreimageHint))
	assert.Error(err, "a preimage that does not satisfy [c]S == R must be rejected")
}

type multiScalarMulFoldedTest struct {
	Points  []G2Affine
	Scalars []Scalar
	Res     G2Affine
}

func (c *multiScalarMulFoldedTest) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	ps := make([]*G2Affine, len(c.Points))
	for i := range c.Points {
		ps[i] = &c.Points[i]
	}
	ss := make([]*Scalar, len(c.Scalars))
	for i := range c.Scalars {
		ss[i] = &c.Scalars[i]
		// folding reads only the first scalar, and none for a single point;
		// range check them all so that the circuit has no unconstrained wire
		g2.fr.AssertIsInRange(ss[i])
	}
	res, err := g2.MultiScalarMul(ps, ss, algopts.WithFoldingScalarMul())
	if err != nil {
		return err
	}
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

// TestMultiScalarMulFoldedSinglePoint checks that folding a single point
// returns the point itself (gamma^0 * P0).
func TestMultiScalarMulFoldedSinglePoint(t *testing.T) {
	assert := test.NewAssert(t)
	var s, gamma fr_bls12381.Element
	s.SetRandom()
	gamma.SetRandom()
	var p bls12381.G2Affine
	p.ScalarMultiplicationBase(s.BigInt(new(big.Int)))
	cp := G2Affine{
		P: g2AffP{
			X: fields_bls12381.E2{A0: emulated.ValueOf[emulated.BLS12381Fp](p.X.A0), A1: emulated.ValueOf[emulated.BLS12381Fp](p.X.A1)},
			Y: fields_bls12381.E2{A0: emulated.ValueOf[emulated.BLS12381Fp](p.Y.A0), A1: emulated.ValueOf[emulated.BLS12381Fp](p.Y.A1)},
		},
	}
	assignment := multiScalarMulFoldedTest{
		Points:  []G2Affine{cp},
		Scalars: []Scalar{emulated.ValueOf[emulated.BLS12381Fr](gamma)},
		Res:     cp,
	}
	err := test.IsSolved(&multiScalarMulFoldedTest{
		Points:  make([]G2Affine, 1),
		Scalars: make([]Scalar, 1),
	}, &assignment, ecc.BN254.ScalarField())
	assert.NoError(err)
}

// forgedScalarMulG2Hint replaces scalarMulG2Hint: for an input point whose X.A0
// is a key of forged it returns the associated (possibly off-curve) point.
func forgedScalarMulG2Hint(forged map[string]bls12381.G2Affine) solver.Hint {
	return func(field *big.Int, inputs []*big.Int, outputs []*big.Int) error {
		return emulated.UnwrapHintContext(field, inputs, outputs, func(hc emulated.HintContext) error {
			moduli := hc.EmulatedModuli()
			baseInputs, baseOutputs := hc.InputsOutputs(moduli[0])
			R, ok := forged[baseInputs[0].String()]
			if !ok {
				return fmt.Errorf("unexpected scalar-mul input")
			}
			R.X.A0.BigInt(baseOutputs[0])
			R.X.A1.BigInt(baseOutputs[1])
			R.Y.A0.BigInt(baseOutputs[2])
			R.Y.A1.BigInt(baseOutputs[3])
			return nil
		})
	}
}

// oddDecompositionScalar returns the first scalar s = sha256(seed‖i) mod r
// (i = 0, 1, …) whose honest 4-D GLV decomposition, computed by the same
// [decomposeScalarG2] and [g2Eigenvalue] as the [rationalReconstructExtG2] hint,
// has all four sub-scalars odd, so that no bit-0 correction fires in
// scalarMulGLVAndFakeGLV. About 1 in 16 scalars qualifies.
func oddDecompositionScalar(seed byte) *big.Int {
	r := fr_bls12381.Modulus()
	for i := uint64(0); ; i++ {
		var buf [9]byte
		buf[0] = seed
		binary.BigEndian.PutUint64(buf[1:], i)
		h := sha256.Sum256(buf[:])
		s := new(big.Int).SetBytes(h[:])
		s.Mod(s, r)
		res := decomposeScalarG2(s, g2Eigenvalue, r)
		if res[0].Bit(0) == 1 && res[1].Bit(0) == 1 && res[2].Bit(0) == 1 && res[3].Bit(0) == 1 {
			return s
		}
	}
}

// TestMultiScalarMulG2OffCurveSummandRegression is a regression for a soundness
// issue in G2.MultiScalarMul: the per-summand fake-GLV outputs R_i were hinted
// and never bound to the curve, only the aggregate Σ R_i was subgroup-checked.
// With R_i = (Q_i.x, y_i) and y_i ≠ ±Q_i.y, every AddUnified(±Q_i, ±R_i) in the
// fake-GLV precomputation sees equal X and different Y and returns O, so the
// accumulator degenerates to the bias and — when all four sub-scalars are odd —
// the closing identity holds for any y_i. Choosing y_1, y_2 so that the chord
// R_1 + R_2 lands on an arbitrary subgroup point T forges the MSM output.
//
// The forgery applies to complete arithmetic only. In incomplete mode the chord
// formula of g2.add has no solution for equal X and different Y, so the same
// witness is rejected independently of the on-curve check; the incomplete case
// is kept to check that the forged witness is rejected in both modes.
func TestMultiScalarMulG2OffCurveSummandRegression(t *testing.T) {
	assert := test.NewAssert(t)
	_, _, _, gen := bls12381.Generators()

	s1 := oddDecompositionScalar(1)
	s2 := oddDecompositionScalar(2)
	var Q1, Q2 bls12381.G2Affine
	Q1.ScalarMultiplication(&gen, big.NewInt(12345))
	Q2.ScalarMultiplication(&gen, big.NewInt(67890))

	var honest, tmp bls12381.G2Affine
	honest.ScalarMultiplication(&Q1, s1)
	tmp.ScalarMultiplication(&Q2, s2)
	honest.Add(&honest, &tmp)

	// Find a subgroup target T ≠ honest such that T.x + Q1.x + Q2.x is a square
	// λ², then solve the chord R1 + R2 = T for y1, y2 with R1.x = Q1.x, R2.x = Q2.x.
	var T, R1, R2 bls12381.G2Affine
	for k := int64(2); ; k++ {
		T.ScalarMultiplication(&gen, big.NewInt(k))
		if T.Equal(&honest) {
			continue
		}
		lam := T.X
		lam.Add(&lam, &Q1.X).Add(&lam, &Q2.X)
		if lam.Legendre() != 1 {
			continue
		}
		lam.Sqrt(&lam)
		R1.X, R2.X = Q1.X, Q2.X
		// y1 = λ(x1 − T.x) − T.y ; y2 = y1 + λ(x2 − x1)
		R1.Y.Sub(&Q1.X, &T.X).Mul(&R1.Y, &lam).Sub(&R1.Y, &T.Y)
		R2.Y.Sub(&Q2.X, &Q1.X).Mul(&R2.Y, &lam).Add(&R2.Y, &R1.Y)
		var nq1, nq2 bls12381.G2Affine
		nq1.Neg(&Q1)
		nq2.Neg(&Q2)
		if R1.Y.Equal(&Q1.Y) || R1.Y.Equal(&nq1.Y) || R2.Y.Equal(&Q2.Y) || R2.Y.Equal(&nq2.Y) {
			continue
		}
		break
	}
	assert.False(R1.IsOnCurve(), "forged summand must be off-curve")
	assert.False(R2.IsOnCurve(), "forged summand must be off-curve")

	newCircuit := func(opts ...algopts.AlgebraOption) *MultiScalarMulTest {
		return &MultiScalarMulTest{Points: make([]G2Affine, 2), Scalars: make([]Scalar, 2), opts: opts}
	}
	newWitness := func(res bls12381.G2Affine) *MultiScalarMulTest {
		return &MultiScalarMulTest{
			Points:  []G2Affine{NewG2Affine(Q1), NewG2Affine(Q2)},
			Scalars: []Scalar{emulated.ValueOf[ScalarField](s1), emulated.ValueOf[ScalarField](s2)},
			Res:     NewG2Affine(res),
		}
	}
	forged := forgedScalarMulG2Hint(map[string]bls12381.G2Affine{
		Q1.X.A0.String(): R1,
		Q2.X.A0.String(): R2,
	})

	for _, tc := range []struct {
		name string
		opts []algopts.AlgebraOption
	}{
		{"complete", nil},
		{"incomplete", []algopts.AlgebraOption{algopts.WithIncompleteArithmetic()}},
	} {
		assert.Run(func(assert *test.Assert) {
			// sanity: the honest witness solves
			err := test.IsSolved(newCircuit(tc.opts...), newWitness(honest), ecc.BN254.ScalarField())
			assert.NoError(err, "honest MSM must solve")
			// the forged witness claims MSM = T with off-curve summands
			err = test.IsSolved(newCircuit(tc.opts...), newWitness(T), ecc.BN254.ScalarField(),
				test.WithReplacementHint(solver.GetHintID(scalarMulG2Hint), forged))
			assert.Error(err, "off-curve MSM summands forged the output — soundness break")
		}, tc.name)
	}
}

// TestMultiScalarMulG2EdgeCases checks that the per-summand on-curve check keeps
// the complete MSM complete: zero scalar, ±1 scalars and the (0,0) point.
func TestMultiScalarMulG2EdgeCases(t *testing.T) {
	assert := test.NewAssert(t)
	_, _, _, gen := bls12381.Generators()
	r := fr_bls12381.Modulus()
	var P1, P2, P3, inf bls12381.G2Affine
	P1.ScalarMultiplication(&gen, big.NewInt(11))
	P2.ScalarMultiplication(&gen, big.NewInt(22))
	P3.ScalarMultiplication(&gen, big.NewInt(33))
	points := []bls12381.G2Affine{P1, P2, P3, inf, P1}
	scalars := []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(r, big.NewInt(1)), big.NewInt(5), big.NewInt(7)}
	var res bls12381.G2Affine
	for i := range points {
		var tmp bls12381.G2Affine
		tmp.ScalarMultiplication(&points[i], scalars[i])
		res.Add(&res, &tmp)
	}
	cP := make([]G2Affine, len(points))
	cS := make([]Scalar, len(points))
	for i := range points {
		cP[i] = NewG2Affine(points[i])
		cS[i] = emulated.ValueOf[ScalarField](scalars[i])
	}
	err := test.IsSolved(&MultiScalarMulTest{Points: make([]G2Affine, len(points)), Scalars: make([]Scalar, len(points))},
		&MultiScalarMulTest{Points: cP, Scalars: cS, Res: NewG2Affine(res)}, ecc.BN254.ScalarField())
	assert.NoError(err)
}

// divE2HintZeroOverZero returns a replacement for the fields_bls12381 divE2Hint
// which computes x/y honestly, except for x = y = 0 where it returns lam. This
// is the slope a malicious prover picks for a chord on equal points.
func divE2HintZeroOverZero(lam bls12381.E2) (solver.HintID, solver.Hint) {
	var id solver.HintID
	found := false
	for _, h := range fields_bls12381.GetHints() {
		if name := solver.GetHintName(h); len(name) >= len(".divE2Hint") && name[len(name)-len(".divE2Hint"):] == ".divE2Hint" {
			id, found = solver.GetHintID(h), true
		}
	}
	if !found {
		panic("divE2Hint not found")
	}
	return id, func(field *big.Int, inputs, outputs []*big.Int) error {
		return emulated.UnwrapHint(inputs, outputs, func(_ *big.Int, in, out []*big.Int) error {
			var a, b, c bls12381.E2
			a.A0.SetBigInt(in[0])
			a.A1.SetBigInt(in[1])
			b.A0.SetBigInt(in[2])
			b.A1.SetBigInt(in[3])
			if a.IsZero() && b.IsZero() {
				c = lam
			} else {
				c.Inverse(&b).Mul(&c, &a)
			}
			c.A0.BigInt(out[0])
			c.A1.BigInt(out[1])
			return nil
		})
	}
}

type multiScalarMulConstG2Test struct {
	Scalars []Scalar
	Res     G2Affine

	points []bls12381.G2Affine
	opts   []algopts.AlgebraOption
}

func (c *multiScalarMulConstG2Test) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	ps := make([]*G2Affine, len(c.points))
	for i := range c.points {
		p := NewG2AffineFixed(c.points[i])
		ps[i] = &p
	}
	ss := make([]*Scalar, len(c.Scalars))
	for i := range c.Scalars {
		ss[i] = &c.Scalars[i]
	}
	res, err := g2.MultiScalarMul(ps, ss, c.opts...)
	if err != nil {
		return err
	}
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

type multiScalarMulFoldedOptsG2Test struct {
	Points []G2Affine
	Gamma  Scalar
	Res    G2Affine

	opts []algopts.AlgebraOption
}

func (c *multiScalarMulFoldedOptsG2Test) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	ps := make([]*G2Affine, len(c.Points))
	for i := range c.Points {
		ps[i] = &c.Points[i]
	}
	res, err := g2.MultiScalarMul(ps, []*Scalar{&c.Gamma}, append([]algopts.AlgebraOption{algopts.WithFoldingScalarMul()}, c.opts...)...)
	if err != nil {
		return err
	}
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

// TestMultiScalarMulG2IncompleteCollisionRegression is a regression for
// https://github.com/Consensys-Incorporated/gnark/issues/1922: with
// [algopts.WithIncompleteArithmetic], G2.MultiScalarMul aggregated the summands
// with the chord-only g2.add, whose slope is pinned by λ·(q.x − p.x) = q.y − p.y.
// When the running sum equals the next summand this is λ·0 = 0 and λ is free:
//
//   - variable points, MSM([Q, Q], [s, s]): λ = √(3x) gives (x, −y) = −[s]Q,
//     which passes the final subgroup check;
//   - constant points (comb path), no subgroup check on the result: the stock
//     hint (λ = 0) gives the off-curve (−2x, −y), accepted without any hint
//     replacement;
//   - folding, MSM([P0, P1], γ) with P0 = [γ]P1: the last add has no check on
//     its result either, so the stock hint again gives (−2x, −y).
//
// A colliding aggregation must make the circuit unsatisfiable. The honest
// witness of non-colliding inputs must still solve.
func TestMultiScalarMulG2IncompleteCollisionRegression(t *testing.T) {
	assert := test.NewAssert(t)
	_, _, _, gen := bls12381.Generators()
	incomplete := []algopts.AlgebraOption{algopts.WithIncompleteArithmetic()}
	var three bls12381.E2
	three.A0.SetUint64(3)

	// s such that 3·x([s]Q) is a square in Fp², so that λ = √(3x) exists.
	var Q, sQ bls12381.G2Affine
	Q.ScalarMultiplication(&gen, big.NewInt(12345))
	var s *big.Int
	var sqrt3x bls12381.E2
	for k := 1; k < 256 && s == nil; k++ {
		cand := oddDecompositionScalar(byte(k))
		sQ.ScalarMultiplication(&Q, cand)
		sqrt3x.Mul(&sQ.X, &three)
		if sqrt3x.Legendre() == 1 {
			sqrt3x.Sqrt(&sqrt3x)
			s = cand
		}
	}
	if s == nil {
		t.Fatal("no scalar with 3·x([s]Q) a square among the 255 candidates")
	}
	var negSQ bls12381.G2Affine
	negSQ.Neg(&sQ)
	if forged := chordWithSlope(sQ, sQ, sqrt3x); !forged.Equal(&negSQ) {
		t.Fatal("λ = √(3x) must give −P")
	}
	stockForged := chordWithSlope(sQ, sQ, bls12381.E2{})
	scalarAssign := []Scalar{emulated.ValueOf[ScalarField](s), emulated.ValueOf[ScalarField](s)}

	assert.Run(func(assert *test.Assert) {
		circuit := &MultiScalarMulTest{Points: make([]G2Affine, 2), Scalars: make([]Scalar, 2), opts: incomplete}
		witness := func(Q2 bls12381.G2Affine, res bls12381.G2Affine) *MultiScalarMulTest {
			return &MultiScalarMulTest{
				Points:  []G2Affine{NewG2Affine(Q), NewG2Affine(Q2)},
				Scalars: scalarAssign,
				Res:     NewG2Affine(res),
			}
		}
		// honest, non-colliding
		var Q2, honest, tmp bls12381.G2Affine
		Q2.ScalarMultiplication(&gen, big.NewInt(67890))
		tmp.ScalarMultiplication(&Q2, s)
		honest.Add(&sQ, &tmp)
		assert.NoError(test.IsSolved(circuit, witness(Q2, honest), ecc.BN254.ScalarField()), "honest MSM must solve")
		// forged −[s]Q instead of [2s]Q
		id, h := divE2HintZeroOverZero(sqrt3x)
		err := test.IsSolved(circuit, witness(Q, negSQ), ecc.BN254.ScalarField(), test.WithReplacementHint(id, h))
		assert.Error(err, "MSM([Q,Q],[s,s]) = −[s]Q accepted — soundness break")
	}, "variable")

	assert.Run(func(assert *test.Assert) {
		var Q2, honest, tmp bls12381.G2Affine
		Q2.ScalarMultiplication(&gen, big.NewInt(67890))
		tmp.ScalarMultiplication(&Q2, s)
		honest.Add(&sQ, &tmp)
		honestCircuit := &multiScalarMulConstG2Test{Scalars: make([]Scalar, 2), points: []bls12381.G2Affine{Q, Q2}, opts: incomplete}
		assert.NoError(test.IsSolved(honestCircuit,
			&multiScalarMulConstG2Test{Scalars: scalarAssign, Res: NewG2Affine(honest)},
			ecc.BN254.ScalarField()), "honest MSM must solve")
		circuit := &multiScalarMulConstG2Test{Scalars: make([]Scalar, 2), points: []bls12381.G2Affine{Q, Q}, opts: incomplete}
		for _, tc := range []struct {
			name string
			res  bls12381.G2Affine
			opts []test.TestEngineOption
		}{
			{"stock-hint", stockForged, nil},
			{"sqrt3x-hint", negSQ, func() []test.TestEngineOption {
				id, h := divE2HintZeroOverZero(sqrt3x)
				return []test.TestEngineOption{test.WithReplacementHint(id, h)}
			}()},
		} {
			err := test.IsSolved(circuit, &multiScalarMulConstG2Test{Scalars: scalarAssign, Res: NewG2Affine(tc.res)},
				ecc.BN254.ScalarField(), tc.opts...)
			assert.Error(err, "constant MSM([Q,Q],[s,s]) forged (%s) — soundness break", tc.name)
		}
	}, "constant")

	assert.Run(func(assert *test.Assert) {
		// P0 = [γ]P1, so the last add is P0 + [γ]P1 = P0 + P0.
		gamma := s
		P1 := Q
		P0 := sQ
		circuit := &multiScalarMulFoldedOptsG2Test{Points: make([]G2Affine, 2), opts: incomplete}
		witness := func(p0, res bls12381.G2Affine) *multiScalarMulFoldedOptsG2Test {
			return &multiScalarMulFoldedOptsG2Test{
				Points: []G2Affine{NewG2Affine(p0), NewG2Affine(P1)},
				Gamma:  emulated.ValueOf[ScalarField](gamma),
				Res:    NewG2Affine(res),
			}
		}
		var P0h, honest bls12381.G2Affine
		P0h.ScalarMultiplication(&gen, big.NewInt(424242))
		honest.Add(&P0h, &sQ)
		assert.NoError(test.IsSolved(circuit, witness(P0h, honest), ecc.BN254.ScalarField()), "honest folded MSM must solve")
		err := test.IsSolved(circuit, witness(P0, stockForged), ecc.BN254.ScalarField())
		assert.Error(err, "folded MSM forged with stock hint — soundness break")
		id, h := divE2HintZeroOverZero(sqrt3x)
		err = test.IsSolved(circuit, witness(P0, negSQ), ecc.BN254.ScalarField(), test.WithReplacementHint(id, h))
		assert.Error(err, "folded MSM forged with λ = √(3x) — soundness break")
	}, "folded")
}

type chordGuardG2Circuit struct {
	P, Q, Res G2Affine

	dbl, guarded bool
}

func (c *chordGuardG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	var r *G2Affine
	switch {
	case c.dbl && c.guarded:
		r = g2.doubleAndAddGuarded(&c.P, &c.Q)
	case c.dbl:
		r = g2.doubleAndAdd(&c.P, &c.Q)
	case c.guarded:
		r = g2.addGuarded(&c.P, &c.Q)
	default:
		r = g2.add(&c.P, &c.Q)
	}
	g2.AssertIsEqual(r, &c.Res)
	return nil
}

// doubleAndAddWithSlope returns doubleAndAdd(P, Q) computed natively with the
// formulas of g2.doubleAndAdd and the first slope λ1 forced to lam.
func doubleAndAddWithSlope(P, Q bls12381.G2Affine, lam bls12381.E2) bls12381.G2Affine {
	var x2, l2, t bls12381.E2
	x2.Square(&lam).Sub(&x2, &P.X).Sub(&x2, &Q.X)
	t.Sub(&x2, &P.X).Inverse(&t)
	l2.Double(&P.Y).Mul(&l2, &t).Add(&l2, &lam)
	var r bls12381.G2Affine
	r.X.Square(&l2).Sub(&r.X, &P.X).Sub(&r.X, &x2)
	r.Y.Sub(&r.X, &P.X).Mul(&r.Y, &l2).Sub(&r.Y, &P.Y)
	return r
}

// TestChordGuardG2 checks that addGuarded and doubleAndAddGuarded, used for
// every incomplete chord of G2.scalarMulGLVAndFakeGLV and the incomplete
// G2.MultiScalarMul aggregation, reject equal inputs. On equal inputs the
// unguarded chord slope is free (λ·0 = 0): with a replaced divE2Hint the plain
// add and doubleAndAdd are satisfied by a prover-chosen slope.
func TestChordGuardG2(t *testing.T) {
	assert := test.NewAssert(t)
	_, _, _, gen := bls12381.Generators()
	var P, P2 bls12381.G2Affine
	P.ScalarMultiplication(&gen, big.NewInt(12345))
	P2.ScalarMultiplication(&gen, big.NewInt(67890))
	var lam bls12381.E2
	lam.A0.SetUint64(42)
	lam.A1.SetUint64(7)
	id, h := divE2HintZeroOverZero(lam)
	forgedAdd := chordWithSlope(P, P, lam)
	forgedDbl := doubleAndAddWithSlope(P, P, lam)
	var honestAdd, honestDbl bls12381.G2Affine
	honestAdd.Add(&P, &P2)
	honestDbl.Double(&P).Add(&honestDbl, &P2)

	for _, dbl := range []bool{false, true} {
		forged, honest := forgedAdd, honestAdd
		if dbl {
			forged, honest = forgedDbl, honestDbl
		}
		w := func(q, res bls12381.G2Affine) *chordGuardG2Circuit {
			return &chordGuardG2Circuit{P: NewG2Affine(P), Q: NewG2Affine(q), Res: NewG2Affine(res)}
		}
		// equal inputs: the unguarded chord accepts the prover-chosen slope
		err := test.IsSolved(&chordGuardG2Circuit{dbl: dbl}, w(P, forged), ecc.BN254.ScalarField(), test.WithReplacementHint(id, h))
		assert.NoError(err, "dbl=%v: unguarded chord must accept a free slope on equal inputs", dbl)
		// the guarded chord rejects it
		err = test.IsSolved(&chordGuardG2Circuit{dbl: dbl, guarded: true}, w(P, forged), ecc.BN254.ScalarField(), test.WithReplacementHint(id, h))
		assert.Error(err, "dbl=%v: guarded chord must reject equal inputs", dbl)
		// distinct inputs still solve
		err = test.IsSolved(&chordGuardG2Circuit{dbl: dbl, guarded: true}, w(P2, honest), ecc.BN254.ScalarField())
		assert.NoError(err, "dbl=%v: guarded chord must accept distinct inputs", dbl)
	}
}

// chordWithSlope returns g2.add(P, Q) computed natively with the chord formula
// and the slope lam: (λ² − P.x − Q.x, λ(P.x − x_r) − P.y).
func chordWithSlope(P, Q bls12381.G2Affine, lam bls12381.E2) bls12381.G2Affine {
	var r bls12381.G2Affine
	r.X.Square(&lam).Sub(&r.X, &P.X).Sub(&r.X, &Q.X)
	r.Y.Sub(&P.X, &r.X).Mul(&r.Y, &lam).Sub(&r.Y, &P.Y)
	return r
}

// chordFromInfinity returns g2.add((0,0), Q): the chord slope Q.y/Q.x is
// unique, so this is what an incomplete aggregation computes when a summand is
// the (0,0) encoding of O.
func chordFromInfinity(Q bls12381.G2Affine) bls12381.G2Affine {
	var lam bls12381.E2
	lam.Inverse(&Q.X).Mul(&lam, &Q.Y)
	return chordWithSlope(bls12381.G2Affine{}, Q, lam)
}

type multiScalarMulFoldedConstLastG2Test struct {
	P0    G2Affine
	Gamma Scalar
	Res   G2Affine

	p1   bls12381.G2Affine
	opts []algopts.AlgebraOption
}

func (c *multiScalarMulFoldedConstLastG2Test) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return fmt.Errorf("new G2 struct: %w", err)
	}
	p1 := NewG2AffineFixed(c.p1)
	res, err := g2.MultiScalarMul([]*G2Affine{&c.P0, &p1}, []*Scalar{&c.Gamma}, append([]algopts.AlgebraOption{algopts.WithFoldingScalarMul()}, c.opts...)...)
	if err != nil {
		return err
	}
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

// TestMultiScalarMulG2IncompleteZeroScalarRegression checks that a zero scalar
// cannot forge the incomplete G2.MultiScalarMul output. The comb (constant
// points) returns the (0,0) encoding of O for s ≡ 0, and the incomplete
// aggregation adds it with the chord formula, whose slope is then unique: the
// result is a fixed wrong point, which a prover who chooses the scalars could
// claim. The same happens in the folding path for γ = 0 and a constant last
// point. With more than one summand, zero scalars are exceptional in incomplete
// mode and must make the circuit unsatisfiable; a single summand is not
// aggregated, so its (0,0) is the correct result.
func TestMultiScalarMulG2IncompleteZeroScalarRegression(t *testing.T) {
	assert := test.NewAssert(t)
	_, _, _, gen := bls12381.Generators()
	incomplete := []algopts.AlgebraOption{algopts.WithIncompleteArithmetic()}
	var P1, P2, s2P2 bls12381.G2Affine
	P1.ScalarMultiplication(&gen, big.NewInt(12345))
	P2.ScalarMultiplication(&gen, big.NewInt(67890))
	s2 := big.NewInt(987654321)
	s2P2.ScalarMultiplication(&P2, s2)

	assert.Run(func(assert *test.Assert) {
		circuit := &multiScalarMulConstG2Test{Scalars: make([]Scalar, 2), points: []bls12381.G2Affine{P1, P2}, opts: incomplete}
		w := func(s1 *big.Int, res bls12381.G2Affine) *multiScalarMulConstG2Test {
			return &multiScalarMulConstG2Test{
				Scalars: []Scalar{emulated.ValueOf[ScalarField](s1), emulated.ValueOf[ScalarField](s2)},
				Res:     NewG2Affine(res),
			}
		}
		// sanity: non-zero scalars solve
		var honest, tmp bls12381.G2Affine
		tmp.ScalarMultiplication(&P1, big.NewInt(5))
		honest.Add(&tmp, &s2P2)
		assert.NoError(test.IsSolved(circuit, w(big.NewInt(5), honest), ecc.BN254.ScalarField()), "honest MSM must solve")
		// s1 = 0: (0,0) + [s2]P2 via the chord
		err := test.IsSolved(circuit, w(big.NewInt(0), chordFromInfinity(s2P2)), ecc.BN254.ScalarField())
		assert.Error(err, "constant MSM with a zero scalar forged — soundness break")
		// s1 = r ≡ 0 as well
		err = test.IsSolved(circuit, w(fr_bls12381.Modulus(), chordFromInfinity(s2P2)), ecc.BN254.ScalarField())
		assert.Error(err, "constant MSM with a scalar r ≡ 0 forged — soundness break")
	}, "constant")

	assert.Run(func(assert *test.Assert) {
		circuit := &multiScalarMulConstG2Test{Scalars: make([]Scalar, 1), points: []bls12381.G2Affine{P1}, opts: incomplete}
		for _, s1 := range []*big.Int{big.NewInt(0), fr_bls12381.Modulus()} {
			err := test.IsSolved(circuit,
				&multiScalarMulConstG2Test{Scalars: []Scalar{emulated.ValueOf[ScalarField](s1)}, Res: NewG2Affine(bls12381.G2Affine{})},
				ecc.BN254.ScalarField())
			assert.NoError(err, "single constant summand with s1 = %s must give (0,0)", s1)
		}
	}, "single-constant")

	assert.Run(func(assert *test.Assert) {
		// MSM([P0, P1], γ) = P0 + [γ]P1 with P1 constant: γ = 0 gives P0 + (0,0).
		circuit := &multiScalarMulFoldedConstLastG2Test{p1: P1, opts: incomplete}
		w := func(gamma *big.Int, res bls12381.G2Affine) *multiScalarMulFoldedConstLastG2Test {
			return &multiScalarMulFoldedConstLastG2Test{P0: NewG2Affine(P2), Gamma: emulated.ValueOf[ScalarField](gamma), Res: NewG2Affine(res)}
		}
		var honest, tmp bls12381.G2Affine
		tmp.ScalarMultiplication(&P1, big.NewInt(5))
		honest.Add(&P2, &tmp)
		assert.NoError(test.IsSolved(circuit, w(big.NewInt(5), honest), ecc.BN254.ScalarField()), "honest folded MSM must solve")
		// g2.add(p[0], (0,0)): p = P2, q = (0,0)
		var lam bls12381.E2
		lam.Neg(&P2.Y)
		var nx bls12381.E2
		nx.Neg(&P2.X).Inverse(&nx)
		lam.Mul(&lam, &nx)
		forged := chordWithSlope(P2, bls12381.G2Affine{}, lam)
		err := test.IsSolved(circuit, w(big.NewInt(0), forged), ecc.BN254.ScalarField())
		assert.Error(err, "folded MSM with γ = 0 forged — soundness break")
	}, "folded")
}

// TestScalarMulG2BySeedChainGCD verifies that every denominator multiple in
// [G2.scalarMulBySeed] is nonzero and coprime to #E'(Fp²) = r·h₂, so no finite
// on-twist point can hit a zero denominator (neither nonzero/0 nor 0/0).
func TestScalarMulG2BySeedChainGCD(t *testing.T) {
	x0, ok := new(big.Int).SetString("-d201000000010000", 16)
	if !ok {
		t.Fatal("parse seed")
	}
	negX0 := new(big.Int).Neg(x0)
	// h₂ = (x₀^8 - 4x₀^7 + 5x₀^6 - 4x₀^4 + 6x₀^3 - 4x₀^2 - 4x₀ + 13) / 9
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
	if new(big.Int).Mod(h2, big.NewInt(9)).Sign() != 0 {
		t.Fatal("h2 numerator not divisible by 9")
	}
	h2.Div(h2, big.NewInt(9))
	r := fr_bls12381.Modulus()
	// Norm of (ψ - x₀) over Z[ζ₁₂] is x₀⁴ - x₀² + 1 == r, coprime to h₂.
	if new(big.Int).GCD(nil, nil, r, h2).Cmp(big.NewInt(1)) != 0 {
		t.Fatal("expected gcd(r, h2) == 1")
	}
	order := new(big.Int).Mul(r, h2)

	checkDenom := func(step string, v *big.Int) {
		t.Helper()
		if v.Sign() == 0 {
			t.Fatalf("%s: zero denominator multiple", step)
		}
		absV := new(big.Int).Abs(v)
		if g := new(big.Int).GCD(nil, nil, absV, order); g.Cmp(big.NewInt(1)) != 0 {
			t.Fatalf("%s: denominator multiple %s shares factor %s with r*h2", step, absV, g)
		}
	}
	dbl := func(step string, a *big.Int) *big.Int {
		checkDenom(step+":a", a)
		twoA := new(big.Int).Lsh(a, 1)
		checkDenom(step+":2a", twoA)
		return twoA
	}
	dblN := func(step string, a *big.Int, n int) *big.Int {
		for range n {
			a = dbl(step, a)
		}
		return a
	}
	add := func(step string, a, b *big.Int) *big.Int {
		checkDenom(step+":a-b", new(big.Int).Sub(a, b))
		checkDenom(step+":a+b", new(big.Int).Add(a, b))
		return new(big.Int).Add(a, b)
	}
	daa := func(step string, a, b *big.Int) *big.Int {
		checkDenom(step+":a-b", new(big.Int).Sub(a, b))
		checkDenom(step+":a+b", new(big.Int).Add(a, b))
		checkDenom(step+":b", b)
		res := new(big.Int).Add(new(big.Int).Lsh(a, 1), b)
		checkDenom(step+":2a+b", res)
		return res
	}

	q := big.NewInt(1)
	q2 := dbl("q2", q)
	q4 := dbl("q4", q2)
	q8 := dbl("q8", q4)
	q16 := dbl("q16", q8)
	q18 := add("q18", q16, q2)
	q32 := dbl("q32", q16)
	q64 := dbl("q64", q32)
	q128 := dbl("q128", q64)
	q192 := add("q192", q128, q64)
	z := add("z210", q192, q18)
	z = dblN("dn7", z, 7)
	z = daa("daa1", z, q)
	z = dblN("dn32", z, 32)
	z = add("add2", z, q)
	z = dblN("dn16", z, 16)
	if z.Cmp(negX0) != 0 {
		t.Fatalf("chain computed %s, want -x0 = %s", z, negX0)
	}
}

type assertIsOnG2Circuit struct {
	Q G2Affine
}

func (c *assertIsOnG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		return err
	}
	g2.AssertIsOnG2(&c.Q)
	return nil
}

func divE2HintStrictNonzero() (solver.HintID, solver.Hint) {
	var id solver.HintID
	for _, h := range fields_bls12381.GetHints() {
		if name := solver.GetHintName(h); len(name) >= len(".divE2Hint") && name[len(name)-len(".divE2Hint"):] == ".divE2Hint" {
			id = solver.GetHintID(h)
			break
		}
	}
	if id == 0 {
		panic("divE2Hint not found")
	}
	return id, func(_ *big.Int, in, out []*big.Int) error {
		return emulated.UnwrapHint(in, out, func(p *big.Int, e, o []*big.Int) error {
			if new(big.Int).Mod(e[2], p).Sign() == 0 && new(big.Int).Mod(e[3], p).Sign() == 0 {
				return errors.New("E2 division by zero")
			}
			var a, b, c bls12381.E2
			a.A0.SetBigInt(e[0])
			a.A1.SetBigInt(e[1])
			b.A0.SetBigInt(e[2])
			b.A1.SetBigInt(e[3])
			c.Inverse(&b).Mul(&c, &a)
			c.A0.BigInt(o[0])
			c.A1.BigInt(o[1])
			return nil
		})
	}
}

func TestAssertIsOnG2InfinityStrictHint(t *testing.T) {
	assert := test.NewAssert(t)
	w := &assertIsOnG2Circuit{Q: NewG2Affine(bls12381.G2Affine{})}
	strictID, strictH := divE2HintStrictNonzero()
	assert.NoError(test.IsSolved(&assertIsOnG2Circuit{}, w, ecc.BN254.ScalarField(),
		test.WithReplacementHint(strictID, strictH)), "AssertIsOnG2((0,0)) must solve without dividing by zero")
	var one bls12381.E2
	one.SetOne()
	zID, zH := divE2HintZeroOverZero(one)
	assert.NoError(test.IsSolved(&assertIsOnG2Circuit{}, w, ecc.BN254.ScalarField(),
		test.WithReplacementHint(zID, zH)), "AssertIsOnG2((0,0)) must not depend on 0/0 hint")
}
