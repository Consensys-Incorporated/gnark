package poseidon2

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/field/babybear"
	poseidonbabybear "github.com/consensys/gnark-crypto/field/babybear/poseidon2"
	"github.com/consensys/gnark-crypto/field/koalabear"
	poseidonkoalabear "github.com/consensys/gnark-crypto/field/koalabear/poseidon2"
	"github.com/consensys/gnark-crypto/field/mamabear"
	poseidonmamabear "github.com/consensys/gnark-crypto/field/mamabear/poseidon2"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/test"
	"github.com/stretchr/testify/require"
)

type permutationCircuit struct {
	In  []frontend.Variable
	Out []frontend.Variable
}

func (c *permutationCircuit) Define(api frontend.API) error {
	p, err := NewPoseidon2(api)
	if err != nil {
		return err
	}
	if err := p.Permutation(c.In); err != nil {
		return err
	}
	for i := range c.In {
		api.AssertIsEqual(c.In[i], c.Out[i])
	}
	return nil
}

// TestMamabearMatchesNative is what pins the in-circuit parameters end to end:
// the gadget rebuilds the linear layers from addition chains rather than
// applying gnark-crypto's dense matrices, so the only thing establishing that
// the two compute the same function is running the whole permutation both ways
// on the same input.
func TestMamabearMatchesNative(t *testing.T) {
	assert := test.NewAssert(t)

	params := poseidonmamabear.GetDefaultParameters()
	width := params.Width
	perm := poseidonmamabear.NewPermutation(width, params.NbFullRounds, params.NbPartialRounds)

	state := make([]mamabear.Element, width)
	for i := range state {
		state[i].SetUint64(uint64(i*7 + 1))
	}
	expected := make([]mamabear.Element, width)
	copy(expected, state)
	require.NoError(t, perm.Permutation(expected))

	in := make([]frontend.Variable, width)
	out := make([]frontend.Variable, width)
	for i := range state {
		in[i] = state[i]
		out[i] = expected[i]
	}

	err := test.IsSolved(
		&permutationCircuit{In: make([]frontend.Variable, width), Out: make([]frontend.Variable, width)},
		&permutationCircuit{In: in, Out: out},
		mamabear.Modulus())
	assert.NoError(err)
}

// TestKoalabearMatchesNative is the koalabear counterpart of
// TestMamabearMatchesNative.
func TestKoalabearMatchesNative(t *testing.T) {
	assert := test.NewAssert(t)

	params := poseidonkoalabear.GetDefaultParameters()
	width := params.Width
	perm := poseidonkoalabear.NewPermutation(width, params.NbFullRounds, params.NbPartialRounds)

	state := make([]koalabear.Element, width)
	for i := range state {
		state[i].SetUint64(uint64(i*7 + 1))
	}
	expected := make([]koalabear.Element, width)
	copy(expected, state)
	require.NoError(t, perm.Permutation(expected))

	in := make([]frontend.Variable, width)
	out := make([]frontend.Variable, width)
	for i := range state {
		in[i] = state[i]
		out[i] = expected[i]
	}

	err := test.IsSolved(
		&permutationCircuit{In: make([]frontend.Variable, width), Out: make([]frontend.Variable, width)},
		&permutationCircuit{In: in, Out: out},
		koalabear.Modulus())
	assert.NoError(err)
}

// TestKoalabearParameters checks the shape of what we hand the gadget.
func TestKoalabearParameters(t *testing.T) {
	p, err := koalabearParameters()
	require.NoError(t, err)
	require.Equal(t, 16, p.Width)
	require.Equal(t, 3, p.DegreeSBox)
	require.Equal(t, 6, p.NbFullRounds)
	require.Equal(t, 21, p.NbPartialRounds)
	require.Len(t, p.DiagM1, p.Width)
	require.Len(t, p.RoundKeys, p.NbFullRounds+p.NbPartialRounds)
	for i, d := range p.DiagM1 {
		require.NotEqual(t, 0, d.Sign(), "DiagM1[%d] is zero", i)
		require.Less(t, d.Cmp(koalabear.Modulus()), 0, "DiagM1[%d] is not reduced", i)
	}
	require.Equal(t, ExternalMatrixPlonky3, p.ExternalMatrix)
}

// TestBabybearMatchesNative is the babybear counterpart of
// TestMamabearMatchesNative.
func TestBabybearMatchesNative(t *testing.T) {
	assert := test.NewAssert(t)

	params := poseidonbabybear.GetDefaultParameters()
	width := params.Width
	perm := poseidonbabybear.NewPermutation(width, params.NbFullRounds, params.NbPartialRounds)

	state := make([]babybear.Element, width)
	for i := range state {
		state[i].SetUint64(uint64(i*7 + 1))
	}
	expected := make([]babybear.Element, width)
	copy(expected, state)
	require.NoError(t, perm.Permutation(expected))

	in := make([]frontend.Variable, width)
	out := make([]frontend.Variable, width)
	for i := range state {
		in[i] = state[i]
		out[i] = expected[i]
	}

	err := test.IsSolved(
		&permutationCircuit{In: make([]frontend.Variable, width), Out: make([]frontend.Variable, width)},
		&permutationCircuit{In: in, Out: out},
		babybear.Modulus())
	assert.NoError(err)
}

// TestBabybearParameters checks the shape of what we hand the gadget.
func TestBabybearParameters(t *testing.T) {
	p, err := babybearParameters()
	require.NoError(t, err)
	require.Equal(t, 16, p.Width)
	require.Equal(t, 7, p.DegreeSBox)
	require.Equal(t, 8, p.NbFullRounds)
	require.Equal(t, 13, p.NbPartialRounds)
	require.Len(t, p.DiagM1, p.Width)
	require.Len(t, p.RoundKeys, p.NbFullRounds+p.NbPartialRounds)
	for i, d := range p.DiagM1 {
		require.NotEqual(t, 0, d.Sign(), "DiagM1[%d] is zero", i)
		require.Less(t, d.Cmp(babybear.Modulus()), 0, "DiagM1[%d] is not reduced", i)
	}
	require.Equal(t, ExternalMatrixPlonky3, p.ExternalMatrix)
}

// TestMamabearParameters checks the shape of what we hand the gadget.
func TestMamabearParameters(t *testing.T) {
	p, err := mamabearParameters()
	require.NoError(t, err)
	require.Equal(t, 12, p.Width)
	require.Equal(t, 3, p.DegreeSBox)
	// Round numbers follow Eq. (1) of the Poseidon2 paper for n = 49, t = 16,
	// d = 3 at kappa = 128: R_F = 8, R_P = ceil(1.075 * 29) = 32. They are NOT
	// koalabear's 6/21 -- the bound grows with min{kappa, log2(p)}, so a wider
	// field needs more rounds. See the gnark-crypto parameters this reads.
	require.Equal(t, 8, p.NbFullRounds)
	require.Equal(t, 32, p.NbPartialRounds)
	require.Len(t, p.DiagM1, p.Width)
	require.Len(t, p.RoundKeys, p.NbFullRounds+p.NbPartialRounds)

	// every diagonal entry must be a non-zero residue: a zero would collapse a
	// state element onto the row sum
	for i, d := range p.DiagM1 {
		require.NotEqual(t, 0, d.Sign(), "DiagM1[%d] is zero", i)
		require.Less(t, d.Cmp(mamabear.Modulus()), 0, "DiagM1[%d] is not reduced", i)
	}

	// mamabear is a small field, so gnark-crypto builds its external layer from
	// the Plonky3 M4 and not the one from the Poseidon2 paper. This is read off
	// the matrix rather than asserted, so the check is that the derivation
	// reaches the expected answer.
	require.Equal(t, ExternalMatrixPlonky3, p.ExternalMatrix)
}

// TestMamabearInternalMatrixShape checks the identity diagM1Of relies on:
// gnark-crypto's dense internal matrix is J + diag(DiagM1).
func TestMamabearInternalMatrixShape(t *testing.T) {
	p, err := mamabearParameters()
	require.NoError(t, err)

	internal := elementsToBigInts(poseidonmamabear.GetDefaultParameters().InternalMatrix())
	require.Len(t, internal, p.Width)

	one := big.NewInt(1)
	for i := range internal {
		require.Len(t, internal[i], p.Width)
		for j := range internal[i] {
			want := new(big.Int).Set(one)
			if i == j {
				want.Add(want, &p.DiagM1[i]).Mod(want, mamabear.Modulus())
			}
			require.Zero(t, internal[i][j].Cmp(want), "internal[%d][%d]", i, j)
		}
	}
}

// TestMamabearExternalMatrixShape checks the block structure externalMatrixOf
// reads M4 out of: the dense external matrix is circ(2*M4, M4, ..., M4).
func TestMamabearExternalMatrixShape(t *testing.T) {
	p, err := mamabearParameters()
	require.NoError(t, err)

	external := elementsToBigInts(poseidonmamabear.GetDefaultParameters().ExternalMatrix())
	require.Len(t, external, p.Width)

	for i := range external {
		require.Len(t, external[i], p.Width)
		for j := range external[i] {
			want := big.NewInt(m4Plonky3[i%4][j%4])
			if i/4 == j/4 {
				want.Lsh(want, 1) // diagonal blocks carry 2*M4
			}
			require.Zero(t, external[i][j].Cmp(want), "external[%d][%d]", i, j)
		}
	}
}

// TestExternalMatrixOfRejectsUnknown checks that a matrix built from neither
// known M4 is an error. The gadget implements the external layer as a fixed
// addition chain, so silently accepting an unrecognised matrix would produce a
// permutation disagreeing with the native one.
func TestExternalMatrixOfRejectsUnknown(t *testing.T) {
	// start from a valid width-8 Plonky3 external matrix, then perturb it
	external := make([][]big.Int, 8)
	for i := range external {
		external[i] = make([]big.Int, 8)
		for j := range external[i] {
			external[i][j].SetInt64(m4Plonky3[i%4][j%4])
			if i/4 == j/4 {
				external[i][j].Lsh(&external[i][j], 1)
			}
		}
	}
	got, err := externalMatrixOf(external)
	require.NoError(t, err)
	require.Equal(t, ExternalMatrixPlonky3, got)

	external[0][4].SetInt64(9) // off-diagonal block is where M4 is read from
	_, err = externalMatrixOf(external)
	require.Error(t, err)

	_, err = externalMatrixOf(external[:6]) // not a multiple of 4
	require.Error(t, err)
}

// TestGetDefaultParametersForFieldUnsupported checks the error path rather than
// a panic for a field we do not have parameters for.
func TestGetDefaultParametersForFieldUnsupported(t *testing.T) {
	_, err := GetDefaultParametersForField(mamabear.Modulus())
	require.NoError(t, err, "mamabear should be supported")
	_, err = GetDefaultParametersForField(koalabear.Modulus())
	require.NoError(t, err, "koalabear should be supported")
	_, err = GetDefaultParametersForField(babybear.Modulus())
	require.NoError(t, err, "babybear should be supported")

	// tinyfield has no poseidon2 parameters
	_, err = GetDefaultParametersForField(mamabear.Modulus().Add(mamabear.Modulus(), mamabear.Modulus()))
	require.Error(t, err)
}

type mamabearPermOnlyCircuit struct {
	In []frontend.Variable
}

func (c *mamabearPermOnlyCircuit) Define(api frontend.API) error {
	p, err := NewPoseidon2(api)
	if err != nil {
		return err
	}
	return p.Permutation(c.In)
}

// TestMamabearConstraintCount pins the in-circuit cost. Every R1CS constraint is
// an S-box multiplication -- the external and internal layers are linear, and
// multiplication by the diagonal constants folds into linear combinations -- so
// the count is exactly 2 muls per S-box (degree 3) times the number of S-boxes:
// width per full round, one per partial round.
func TestMamabearConstraintCount(t *testing.T) {
	p, err := mamabearParameters()
	require.NoError(t, err)

	ccs, err := frontend.CompileU64W1(mamabear.Modulus(), r1cs.NewBuilder,
		&mamabearPermOnlyCircuit{In: make([]frontend.Variable, p.Width)})
	require.NoError(t, err)

	nbSBoxes := p.NbFullRounds*p.Width + p.NbPartialRounds
	require.Equal(t, 2*nbSBoxes, ccs.GetNbConstraints(),
		"expected one constraint per S-box multiplication")
}
