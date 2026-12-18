package sw_bn254

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	fp_bn "github.com/consensys/gnark-crypto/ecc/bn254/fp"
	fr_bn "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/algopts"
	"github.com/consensys/gnark/std/algebra/emulated/fields_bn254"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test"
)

type addG2Circuit struct {
	In1, In2 G2Affine
	Res      G2Affine
}

func (c *addG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		panic(err)
	}
	res := g2.add(&c.In1, &c.In2)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestAddG2TestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	_, in2 := randomG1G2Affines()
	var res bn254.G2Affine
	res.Add(&in1, &in2)
	witness := addG2Circuit{
		In1: NewG2Affine(in1),
		In2: NewG2Affine(in2),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&addG2Circuit{}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err)
}

type doubleG2Circuit struct {
	In1 G2Affine
	Res G2Affine
}

func (c *doubleG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		panic(err)
	}
	res := g2.double(&c.In1)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestDoubleG2TestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	var res bn254.G2Affine
	var in1Jac, resJac bn254.G2Jac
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
		panic(err)
	}
	res := g2.doubleAndAdd(&c.In1, &c.In2)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestDoubleAndAddG2TestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	_, in2 := randomG1G2Affines()
	var res bn254.G2Affine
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

type mulG2Circuit struct {
	In, Res G2Affine
	S       Scalar

	incompleteArithmetic bool
}

func (c *mulG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		panic(err)
	}
	opts := []algopts.AlgebraOption{}
	if c.incompleteArithmetic {
		opts = append(opts, algopts.WithIncompleteArithmetic())
	}
	res := g2.ScalarMul(&c.In, &c.S, opts...)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestScalarMulG2EdgeCases(t *testing.T) {
	_, _, _, gen := bn254.Generators()
	var zero, negGen, sevenGen bn254.G2Affine
	negGen.Neg(&gen)
	sevenGen.ScalarMultiplication(&gen, big.NewInt(7))

	testCases := []struct {
		name                 string
		point                bn254.G2Affine
		scalar               *big.Int
		expected             bn254.G2Affine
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
			}
			witness := mulG2Circuit{
				In:                   NewG2Affine(tc.point),
				S:                    emulated.ValueOf[ScalarField](tc.scalar),
				Res:                  NewG2Affine(tc.expected),
				incompleteArithmetic: tc.incompleteArithmetic,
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
		panic(err)
	}
	P := G2Affine{P: g2AffP{
		X: fields_bn254.E2{
			A0: emulated.ValueOf[BaseField](c.px0),
			A1: emulated.ValueOf[BaseField](c.px1),
		},
		Y: fields_bn254.E2{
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
	_, _, _, gen := bn254.Generators()
	var P bn254.G2Affine
	P.ScalarMultiplication(&gen, big.NewInt(12345))
	px0, px1 := P.X.A0.BigInt(new(big.Int)), P.X.A1.BigInt(new(big.Int))
	py0, py1 := P.Y.A0.BigInt(new(big.Int)), P.Y.A1.BigInt(new(big.Int))
	r := fr_bn.Modulus()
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
		var S bn254.G2Affine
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

type scalarMulG2BySeedCircuit struct {
	In1 G2Affine
	Res G2Affine
}

func (c *scalarMulG2BySeedCircuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		panic(err)
	}
	res := g2.scalarMulBySeed(&c.In1)
	g2.AssertIsEqual(res, &c.Res)
	return nil
}

func TestScalarMulG2BySeedTestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	var res bn254.G2Affine
	x0, _ := new(big.Int).SetString("4965661367192848881", 10)
	res.ScalarMultiplication(&in1, x0)
	witness := scalarMulG2BySeedCircuit{
		In1: NewG2Affine(in1),
		Res: NewG2Affine(res),
	}
	err := test.IsSolved(&scalarMulG2BySeedCircuit{}, &witness, ecc.BN254.ScalarField())
	assert.NoError(err)
}

type endomorphismG2Circuit struct {
	In1 G2Affine
}

func (c *endomorphismG2Circuit) Define(api frontend.API) error {
	g2, err := NewG2(api)
	if err != nil {
		panic(err)
	}
	res1 := g2.phi(&c.In1)
	res2 := g2.psi(&c.In1)
	res2 = g2.psi(res2)
	g2.AssertIsEqual(res1, res2)
	return nil
}

func TestEndomorphismG2TestSolve(t *testing.T) {
	assert := test.NewAssert(t)
	_, in1 := randomG1G2Affines()
	witness := endomorphismG2Circuit{
		In1: NewG2Affine(in1),
	}
	err := test.IsSolved(&endomorphismG2Circuit{}, &witness, ecc.BN254.ScalarField())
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
		var Q bn254.G2Affine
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

	_, _, _, gen := bn254.Generators()
	var pt, res bn254.G2Affine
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

// divE2HintZeroOverZero returns a replacement for the fields_bn254 divE2Hint
// which computes x/y honestly, except for x = y = 0 where it returns lam.
func divE2HintZeroOverZero(lam bn254.E2) (solver.HintID, solver.Hint) {
	var id solver.HintID
	found := false
	for _, h := range fields_bn254.GetHints() {
		if name := solver.GetHintName(h); len(name) >= len(".divE2Hint") && name[len(name)-len(".divE2Hint"):] == ".divE2Hint" {
			id, found = solver.GetHintID(h), true
		}
	}
	if !found {
		panic("divE2Hint not found")
	}
	return id, func(field *big.Int, inputs, outputs []*big.Int) error {
		return emulated.UnwrapHint(inputs, outputs, func(_ *big.Int, in, out []*big.Int) error {
			var a, b, c bn254.E2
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

// addWithSlope and doubleAndAddWithSlope return add(P, Q) and
// doubleAndAdd(P, Q) computed natively with the formulas of g2.add and
// g2.doubleAndAdd and the (first) slope forced to lam.
func addWithSlope(P, Q bn254.G2Affine, lam bn254.E2) bn254.G2Affine {
	var r bn254.G2Affine
	r.X.Square(&lam).Sub(&r.X, &P.X).Sub(&r.X, &Q.X)
	r.Y.Sub(&P.X, &r.X).Mul(&r.Y, &lam).Sub(&r.Y, &P.Y)
	return r
}

func doubleAndAddWithSlope(P, Q bn254.G2Affine, lam bn254.E2) bn254.G2Affine {
	var x2, l2, t bn254.E2
	x2.Square(&lam).Sub(&x2, &P.X).Sub(&x2, &Q.X)
	t.Sub(&x2, &P.X).Inverse(&t)
	l2.Double(&P.Y).Mul(&l2, &t).Add(&l2, &lam)
	var r bn254.G2Affine
	r.X.Square(&l2).Sub(&r.X, &P.X).Sub(&r.X, &x2)
	r.Y.Sub(&r.X, &P.X).Mul(&r.Y, &l2).Sub(&r.Y, &P.Y)
	return r
}

// TestChordGuardG2 checks that addGuarded and doubleAndAddGuarded, used for
// every incomplete chord of G2.scalarMulGLVAndFakeGLV, reject equal inputs. On
// equal inputs the unguarded chord slope is free (λ·0 = 0): with a replaced
// divE2Hint the plain add and doubleAndAdd are satisfied by a prover-chosen
// slope.
func TestChordGuardG2(t *testing.T) {
	assert := test.NewAssert(t)
	_, _, _, gen := bn254.Generators()
	var P, P2 bn254.G2Affine
	P.ScalarMultiplication(&gen, big.NewInt(12345))
	P2.ScalarMultiplication(&gen, big.NewInt(67890))
	var lam bn254.E2
	lam.A0.SetUint64(42)
	lam.A1.SetUint64(7)
	id, h := divE2HintZeroOverZero(lam)
	var honestAdd, honestDbl bn254.G2Affine
	honestAdd.Add(&P, &P2)
	honestDbl.Double(&P).Add(&honestDbl, &P2)

	for _, dbl := range []bool{false, true} {
		forged, honest := addWithSlope(P, P, lam), honestAdd
		if dbl {
			forged, honest = doubleAndAddWithSlope(P, P, lam), honestDbl
		}
		w := func(q, res bn254.G2Affine) *chordGuardG2Circuit {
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

// TestBN254G2ShortVectorChainGCD verifies the algebraic invariants relied on by
// [Pairing.IsOnG2] and [Pairing.AssertIsOnG2]:
//  1. Every denominator multiple in [G2.scalarMulBySeed] is nonzero and coprime
//     to #E'(Fp²) = r·(2p - r) (and gcd(x₀, r·(2p - r)) = 1).
//  2. The six p = ±q collision endomorphisms in [Pairing.computeG2ShortVector]'s
//     three sub calls (over Z[ζ₁₂] where ψ⁴ - ψ² + 1 = 0) have norms
//     {4, 13, 36, 37}, all coprime to r·(2p - r), and r·(2p - r) is odd.
func TestBN254G2ShortVectorChainGCD(t *testing.T) {
	x0 := big.NewInt(4965661367192848881)
	p := fp_bn.Modulus()
	r := fr_bn.Modulus()
	h2 := new(big.Int).Sub(new(big.Int).Lsh(p, 1), r) // 2p - r
	order := new(big.Int).Mul(r, h2)

	checkDenom := func(step string, v *big.Int) {
		t.Helper()
		if v.Sign() == 0 {
			t.Fatalf("%s: zero denominator multiple", step)
		}
		absV := new(big.Int).Abs(v)
		if g := new(big.Int).GCD(nil, nil, absV, order); g.Cmp(big.NewInt(1)) != 0 {
			t.Fatalf("%s: denominator multiple %s shares factor %s with r*(2p-r)", step, absV, g)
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
	z := dbl("1", q)
	t0 := add("2", q, z)
	t2 := add("3", q, t0)
	t1 := add("4", z, t2)
	z = daa("5", t1, t0)
	t0 = add("6", t0, z)
	t2 = add("7", t2, t0)
	t1 = add("8", t1, t2)
	t0 = add("9", t0, t1)
	t1 = add("10", t1, t0)
	t0 = add("11", t0, t1)
	t2 = add("12", t2, t0)
	t1 = daa("13", t2, t1)
	t2 = add("14", t2, t1)
	z = add("15", z, t2)
	t2 = add("16", t2, z)
	z = daa("17", t2, z)
	t0 = add("18", t0, z)
	t1 = add("19", t1, t0)
	t3 := dbl("20", t1)
	t3 = daa("21", t3, t1)
	t2 = add("22", t2, t3)
	t1 = add("23", t1, t2)
	t2 = add("24", t2, t1)
	t2 = dblN("25", t2, 16)
	t1 = daa("26", t2, t1)
	t1 = dblN("27", t1, 13)
	t0 = daa("28", t1, t0)
	t0 = dblN("29", t0, 15)
	z = daa("30", t0, z)
	if z.Cmp(x0) != 0 {
		t.Fatalf("chain computed %s, want x0 = %s", z, x0)
	}
	checkDenom("x0", x0)

	// Norms over Z[ζ₁₂] (ψ⁴ - ψ² + 1 = 0) of the six p = ±q collision
	// endomorphisms in computeG2ShortVector:
	//   sub1: 2ψ ± 1                 -> norms 13, 13
	//   sub2: 2ψ² - ψ ± 1            -> norms 13, 37
	//   sub3: 2ψ³ - ψ² - ψ ± 1       -> norms 36, 4
	for _, norm := range []int64{4, 13, 36, 37} {
		checkDenom("sub_norm", big.NewInt(norm))
	}
}

type assertIsOnG2Circuit struct {
	Q G2Affine
}

func (c *assertIsOnG2Circuit) Define(api frontend.API) error {
	pr, err := NewPairing(api)
	if err != nil {
		return err
	}
	pr.AssertIsOnG2(&c.Q)
	return nil
}

func divE2HintStrictNonzero() (solver.HintID, solver.Hint) {
	var id solver.HintID
	for _, h := range fields_bn254.GetHints() {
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
			var a, b, c bn254.E2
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
	w := &assertIsOnG2Circuit{Q: NewG2Affine(bn254.G2Affine{})}
	strictID, strictH := divE2HintStrictNonzero()
	assert.NoError(test.IsSolved(&assertIsOnG2Circuit{}, w, ecc.BN254.ScalarField(),
		test.WithReplacementHint(strictID, strictH)), "AssertIsOnG2((0,0)) must solve without dividing by zero")
	var one bn254.E2
	one.SetOne()
	zID, zH := divE2HintZeroOverZero(one)
	assert.NoError(test.IsSolved(&assertIsOnG2Circuit{}, w, ecc.BN254.ScalarField(),
		test.WithReplacementHint(zID, zH)), "AssertIsOnG2((0,0)) must not depend on 0/0 hint")
}
