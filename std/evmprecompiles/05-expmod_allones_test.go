package evmprecompiles

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/emulated/emparams"
	"github.com/consensys/gnark/test"
)

// expmodGenericCircuit checks [Expmod] over an arbitrary parameter type.
type expmodGenericCircuit[P emulated.FieldParams] struct {
	Base, Exp, Mod, Result emulated.Element[P]
}

func (c *expmodGenericCircuit[P]) Define(api frontend.API) error {
	f, err := emulated.NewField[P](api)
	if err != nil {
		return err
	}
	res := Expmod(api, &c.Base, &c.Exp, &c.Mod)
	// the result is canonical (smaller than the modulus, which itself is at
	// most 2^N-1), so equality in the emulated field is integer equality.
	f.AssertIsEqual(res, &c.Result)
	return nil
}

func solveExpmodGeneric[P emulated.FieldParams](base, exp, mod, result *big.Int) error {
	return test.IsSolved(&expmodGenericCircuit[P]{}, &expmodGenericCircuit[P]{
		Base:   emulated.ValueOf[P](base),
		Exp:    emulated.ValueOf[P](exp),
		Mod:    emulated.ValueOf[P](mod),
		Result: emulated.ValueOf[P](result),
	}, ecc.BLS12_377.ScalarField())
}

func allOnes(bits int) *big.Int {
	return new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(bits)), big.NewInt(1))
}

// runExpmodAllOnes checks that [Expmod] evaluates inputs equal to 2^N-1, where
// N is the bit width of the parameter type, as integers. The value 2^N-1 is the
// emulation modulus of the parameter type, but it is a valid MODEXP input (N/8
// bytes of 0xff) for the base, the exponent and the modulus.
func runExpmodAllOnes[P emulated.FieldParams](t *testing.T, bits int) {
	assert := test.NewAssert(t)
	ones := allOnes(bits)
	testCases := []struct {
		name           string
		base, exp, mod *big.Int
	}{
		{"modulus", big.NewInt(3), big.NewInt(5), ones},
		{"exponent", big.NewInt(3), ones, big.NewInt(7)},
		{"base", ones, big.NewInt(5), big.NewInt(1000003)},
		{"all", ones, ones, ones},
		{"exponent-modulus", big.NewInt(3), ones, ones},
	}
	for _, tc := range testCases {
		assert.Run(func(assert *test.Assert) {
			want := new(big.Int).Exp(tc.base, tc.exp, tc.mod)
			assert.NoError(solveExpmodGeneric[P](tc.base, tc.exp, tc.mod, want), "correct result must be accepted")
			// the value obtained when 2^N-1 is taken as 0: either the result
			// forced to zero (modulus) or the power for exponent zero.
			for _, wrong := range []*big.Int{big.NewInt(0), big.NewInt(1)} {
				if wrong.Cmp(want) == 0 {
					continue
				}
				assert.Error(solveExpmodGeneric[P](tc.base, tc.exp, tc.mod, wrong), "result %s must be rejected", wrong)
			}
		}, tc.name)
	}
}

func TestExpmodAllOnesInputs(t *testing.T) {
	t.Run("256", func(t *testing.T) { runExpmodAllOnes[emparams.Mod1e256](t, 256) })
	t.Run("512", func(t *testing.T) { runExpmodAllOnes[emparams.Mod1e512](t, 512) })
	t.Run("4096", func(t *testing.T) {
		if testing.Short() {
			t.Skip("skipping 4096-bit cases in short mode")
		}
		runExpmodAllOnes[emparams.Mod1e4096](t, 4096)
	})
}

// expmodConstAllOnesModulusCircuit uses a constant modulus equal to 2^N-1.
type expmodConstAllOnesModulusCircuit[P emulated.FieldParams] struct {
	Base, Exp, Result emulated.Element[P]
}

func (c *expmodConstAllOnesModulusCircuit[P]) Define(api frontend.API) error {
	f, err := emulated.NewField[P](api)
	if err != nil {
		return err
	}
	var fp P
	mod := emulated.ValueOf[P](fp.Modulus())
	res := Expmod(api, &c.Base, &c.Exp, &mod)
	f.AssertIsEqual(res, &c.Result)
	return nil
}

func TestExpmodConstAllOnesModulus(t *testing.T) {
	assert := test.NewAssert(t)
	type P = emparams.Mod1e256
	base, exp := big.NewInt(3), big.NewInt(5)
	want := new(big.Int).Exp(base, exp, allOnes(256))
	// the test engine does not see the in-circuit modulus as a constant, so
	// compile the circuit to cover the compile-time checks on a constant
	// modulus.
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &expmodConstAllOnesModulusCircuit[P]{})
	assert.NoError(err)
	solve := func(result *big.Int) error {
		w, err := frontend.NewWitness(&expmodConstAllOnesModulusCircuit[P]{
			Base:   emulated.ValueOf[P](base),
			Exp:    emulated.ValueOf[P](exp),
			Result: emulated.ValueOf[P](result),
		}, ecc.BN254.ScalarField())
		if err != nil {
			return err
		}
		_, err = ccs.Solve(w)
		return err
	}
	assert.NoError(solve(want))
	assert.Error(solve(big.NewInt(0)))
}

// expmodConstZeroBaseAllOnesCircuit tests [Expmod] with a compile-time zero
// base and an all-ones witness exponent.
type expmodConstZeroBaseAllOnesCircuit[P emulated.FieldParams] struct {
	Exp, Mod, Result emulated.Element[P]
}

func (c *expmodConstZeroBaseAllOnesCircuit[P]) Define(api frontend.API) error {
	f, err := emulated.NewField[P](api)
	if err != nil {
		return err
	}
	res := Expmod(api, f.Zero(), &c.Exp, &c.Mod)
	f.AssertIsEqual(res, &c.Result)
	return nil
}

func TestExpmodConstZeroBaseAllOnesExponent(t *testing.T) {
	assert := test.NewAssert(t)
	type P = emparams.Mod1e256
	ones := allOnes(256)
	solve := func(exp, mod, result *big.Int) error {
		return test.IsSolved(&expmodConstZeroBaseAllOnesCircuit[P]{}, &expmodConstZeroBaseAllOnesCircuit[P]{
			Exp:    emulated.ValueOf[P](exp),
			Mod:    emulated.ValueOf[P](mod),
			Result: emulated.ValueOf[P](result),
		}, ecc.BLS12_377.ScalarField())
	}
	assert.NoError(solve(ones, big.NewInt(7), big.NewInt(0)))
	assert.Error(solve(ones, big.NewInt(7), big.NewInt(1)))
	assert.NoError(solve(ones, ones, big.NewInt(0)))
	assert.Error(solve(ones, ones, big.NewInt(1)))
	assert.NoError(solve(big.NewInt(0), ones, big.NewInt(1)))
	assert.NoError(solve(big.NewInt(0), big.NewInt(0), big.NewInt(0)))
}

func TestExpmodRejectsNonAllOnesParams(t *testing.T) {
	assert := test.NewAssert(t)
	_, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &expmodGenericCircuit[emparams.BN254Fp]{})
	assert.Error(err)
	assert.Contains(err.Error(), "2^N-1")
}
