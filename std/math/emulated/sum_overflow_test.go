package emulated

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/field/koalabear"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

// sumHighOverflowCircuit doubles every input with lazy additions until it
// carries the maximal allowed overflow and then sums all of them.
type sumHighOverflowCircuit[T FieldParams] struct {
	Inputs   []Element[T]
	Expected Element[T]
	// nbDoublings is set at Define time so that the witness can be computed.
	nbDoublings *int
}

func (c *sumHighOverflowCircuit[T]) Define(api frontend.API) error {
	f, err := NewField[T](api)
	if err != nil {
		return err
	}
	inputs := make([]*Element[T], len(c.Inputs))
	k := 0
	for i := range c.Inputs {
		h := &c.Inputs[i]
		k = 0
		for h.overflow < f.maxOverflow() {
			h = f.Add(h, h)
			k++
		}
		inputs[i] = h
	}
	if c.nbDoublings != nil {
		*c.nbDoublings = k
	}
	res := f.Sum(inputs...)
	if res.overflow > f.maxOverflow() {
		return fmt.Errorf("sum overflow %d exceeds max %d", res.overflow, f.maxOverflow())
	}
	f.AssertIsEqual(res, &c.Expected)
	return nil
}

// sumChainCircuit accumulates with Sum in a loop: acc = Sum(acc, acc).
type sumChainCircuit[T FieldParams] struct {
	X        Element[T]
	Expected Element[T]
	nbIter   int
}

func (c *sumChainCircuit[T]) Define(api frontend.API) error {
	f, err := NewField[T](api)
	if err != nil {
		return err
	}
	acc := &c.X
	for range c.nbIter {
		acc = f.Sum(acc, acc)
		if acc.overflow > f.maxOverflow() {
			return fmt.Errorf("sum overflow %d exceeds max %d", acc.overflow, f.maxOverflow())
		}
	}
	f.AssertIsEqual(acc, &c.Expected)
	return nil
}

// sumManyCircuit sums the same element nbInputs times.
type sumManyCircuit[T FieldParams] struct {
	X        Element[T]
	Expected Element[T]
	nbInputs int
}

func (c *sumManyCircuit[T]) Define(api frontend.API) error {
	f, err := NewField[T](api)
	if err != nil {
		return err
	}
	inputs := make([]*Element[T], c.nbInputs)
	for i := range inputs {
		inputs[i] = &c.X
	}
	res := f.Sum(inputs...)
	if res.overflow > f.maxOverflow() {
		return fmt.Errorf("sum overflow %d exceeds max %d", res.overflow, f.maxOverflow())
	}
	f.AssertIsEqual(res, &c.Expected)
	return nil
}

func randEmulated[T FieldParams]() *big.Int {
	var fp T
	v, _ := rand.Int(rand.Reader, fp.Modulus())
	return v
}

func testSumHighOverflow[T FieldParams](t *testing.T, native *big.Int, nbInputs int) {
	var fp T
	vals := make([]*big.Int, nbInputs)
	inputs := make([]Element[T], nbInputs)
	for i := range vals {
		vals[i] = randEmulated[T]()
		inputs[i] = ValueOf[T](vals[i])
	}
	// the number of doublings depends on the field parameters, obtain it from
	// a first run.
	k := 0
	_ = test.IsSolved(&sumHighOverflowCircuit[T]{Inputs: make([]Element[T], nbInputs), nbDoublings: &k},
		&sumHighOverflowCircuit[T]{Inputs: inputs, Expected: ValueOf[T](0)}, native)
	expected := new(big.Int)
	for i := range vals {
		expected.Add(expected, vals[i])
	}
	expected.Lsh(expected, uint(k))
	expected.Mod(expected, fp.Modulus())
	circuit := &sumHighOverflowCircuit[T]{Inputs: make([]Element[T], nbInputs)}
	witness := &sumHighOverflowCircuit[T]{Inputs: inputs, Expected: ValueOf[T](expected)}
	if err := test.IsSolved(circuit, witness, native); err != nil {
		t.Fatal(err)
	}
}

func testSumChain[T FieldParams](t *testing.T, native *big.Int, nbIter int) {
	var fp T
	x := randEmulated[T]()
	expected := new(big.Int).Lsh(x, uint(nbIter))
	expected.Mod(expected, fp.Modulus())
	circuit := &sumChainCircuit[T]{nbIter: nbIter}
	witness := &sumChainCircuit[T]{X: ValueOf[T](x), Expected: ValueOf[T](expected)}
	if err := test.IsSolved(circuit, witness, native); err != nil {
		t.Fatal(err)
	}
}

func testSumMany[T FieldParams](t *testing.T, native *big.Int, nbInputs int) {
	var fp T
	x := randEmulated[T]()
	expected := new(big.Int).Mul(x, big.NewInt(int64(nbInputs)))
	expected.Mod(expected, fp.Modulus())
	circuit := &sumManyCircuit[T]{nbInputs: nbInputs}
	witness := &sumManyCircuit[T]{X: ValueOf[T](x), Expected: ValueOf[T](expected), nbInputs: nbInputs}
	if err := test.IsSolved(circuit, witness, native); err != nil {
		t.Fatal(err)
	}
}

// TestRegressionSumOverflowBound checks that the result of [Field.Sum] never
// exceeds the maximal overflow and is correct, also when the inputs already
// carry a large overflow or when Sum is used as an accumulator.
func TestRegressionSumOverflowBound(t *testing.T) {
	for _, nbInputs := range []int{2, 3, 17} {
		t.Run(fmt.Sprintf("high/Secp256k1Fp/BN254/n=%d", nbInputs), func(t *testing.T) {
			testSumHighOverflow[Secp256k1Fp](t, ecc.BN254.ScalarField(), nbInputs)
		})
		t.Run(fmt.Sprintf("high/BN254Fp/BLS12-377/n=%d", nbInputs), func(t *testing.T) {
			testSumHighOverflow[BN254Fp](t, ecc.BLS12_377.ScalarField(), nbInputs)
		})
		t.Run(fmt.Sprintf("high/Goldilocks/BN254/n=%d", nbInputs), func(t *testing.T) {
			testSumHighOverflow[Goldilocks](t, ecc.BN254.ScalarField(), nbInputs)
		})
		t.Run(fmt.Sprintf("high/BN254Fp/KoalaBear/n=%d", nbInputs), func(t *testing.T) {
			testSumHighOverflow[BN254Fp](t, koalabear.Modulus(), nbInputs)
		})
	}
	t.Run("chain/Secp256k1Fp/BN254", func(t *testing.T) {
		testSumChain[Secp256k1Fp](t, ecc.BN254.ScalarField(), 100)
	})
	t.Run("chain/BN254Fp/BLS12-377", func(t *testing.T) {
		testSumChain[BN254Fp](t, ecc.BLS12_377.ScalarField(), 100)
	})
	t.Run("chain/Goldilocks/BN254", func(t *testing.T) {
		testSumChain[Goldilocks](t, ecc.BN254.ScalarField(), 100)
	})
	t.Run("chain/BN254Fp/KoalaBear", func(t *testing.T) {
		testSumChain[BN254Fp](t, koalabear.Modulus(), 20)
	})
	// on KoalaBear the maximal overflow is 14 bits, so summing more than 2^14
	// inputs doesn't fit even with reduced inputs and the sum is split.
	t.Run("many/BN254Fp/KoalaBear", func(t *testing.T) {
		testSumMany[BN254Fp](t, koalabear.Modulus(), 1<<14+3)
	})
}

// sumAccumulateCircuit accumulates with Sum without any reductions in between
// and then asserts equality. The accumulator overflow must stay within the
// bound which the small field multiplication check relies on.
type sumAccumulateCircuit[T FieldParams] struct {
	X        Element[T]
	Expected Element[T]
	nbIter   int
}

func (c *sumAccumulateCircuit[T]) Define(api frontend.API) error {
	f, err := NewField[T](api)
	if err != nil {
		return err
	}
	acc := &c.X
	for range c.nbIter {
		acc = f.Sum(acc, acc)
	}
	f.AssertIsEqual(acc, &c.Expected)
	return nil
}

// TestRegressionSumOverflowHint checks that a long Sum accumulation in the
// small field mode (Goldilocks over BN254) is not satisfied by a hint returning
// a wrong remainder r and the quotient q = (a-r)/p computed in the native field.
func TestRegressionSumOverflowHint(t *testing.T) {
	assert := test.NewAssert(t)
	native := ecc.BN254.ScalarField()
	p := Goldilocks{}.Modulus()
	const nbIter = 94 // overflow 188 without the fix
	x := big.NewInt(1)
	honest := new(big.Int).Lsh(x, nbIter)
	honest.Mod(honest, p)
	pInvNative := new(big.Int).ModInverse(p, native)
	nativeQuotient := func(ab, r *big.Int) *big.Int {
		q := new(big.Int).Sub(ab, r)
		return q.Mul(q, pInvNative).Mod(q, native)
	}
	// choose a wrong result whose quotient fits in 2*64+188-64+1 = 253 bits.
	var wrong *big.Int
	for i := int64(1000); ; i++ {
		wrong = big.NewInt(i)
		if nativeQuotient(new(big.Int).Lsh(x, nbIter), wrong).BitLen() <= 253 {
			break
		}
	}
	wrongHint := func(mod *big.Int, inputs, outputs []*big.Int) error {
		ab := new(big.Int).Mul(inputs[2], inputs[3])
		if ab.BitLen() <= 70 {
			// honest for small products
			return smallMulHint(mod, inputs, outputs)
		}
		outputs[0].Set(nativeQuotient(ab, wrong))
		outputs[1].Set(wrong)
		return nil
	}

	circuit := &sumAccumulateCircuit[Goldilocks]{nbIter: nbIter}
	valid := &sumAccumulateCircuit[Goldilocks]{X: ValueOf[Goldilocks](x), Expected: ValueOf[Goldilocks](honest)}
	invalid := &sumAccumulateCircuit[Goldilocks]{X: ValueOf[Goldilocks](x), Expected: ValueOf[Goldilocks](wrong)}

	err := test.IsSolved(circuit, valid, native)
	assert.NoError(err, "honest witness")
	err = test.IsSolved(circuit, invalid, native, test.WithReplacementHint(solver.GetHintID(smallMulHint), wrongHint))
	assert.Error(err, "wrong witness with wrong hint")
}

// sumOverflowValueCircuit checks the overflow of the result of Sum: the sum of
// n inputs with overflow o has overflow o+ceil(log2(n)), and in particular the
// sum of two inputs has the same overflow as [Field.Add].
type sumOverflowValueCircuit[T FieldParams] struct {
	X Element[T]
}

func (c *sumOverflowValueCircuit[T]) Define(api frontend.API) error {
	f, err := NewField[T](api)
	if err != nil {
		return err
	}
	x := f.Add(&c.X, &c.X) // overflow 1
	for n, expected := range map[int]uint{2: 1, 3: 2, 4: 2, 5: 3, 8: 3, 9: 4, 1024: 10, 1025: 11} {
		inputs := make([]*Element[T], n)
		for i := range inputs {
			inputs[i] = x
		}
		if got := f.Sum(inputs...).overflow; got != x.overflow+expected {
			return fmt.Errorf("n=%d: overflow %d, expected %d", n, got, x.overflow+expected)
		}
	}
	if s, a := f.Sum(x, x), f.Add(x, x); s.overflow != a.overflow {
		return fmt.Errorf("Sum(x, x) overflow %d != Add(x, x) overflow %d", s.overflow, a.overflow)
	}
	return nil
}

func TestSumOverflowValue(t *testing.T) {
	err := test.IsSolved(&sumOverflowValueCircuit[Secp256k1Fp]{}, &sumOverflowValueCircuit[Secp256k1Fp]{X: ValueOf[Secp256k1Fp](3)}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
}
