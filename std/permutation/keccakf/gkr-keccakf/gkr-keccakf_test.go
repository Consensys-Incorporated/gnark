package gkr_keccakf

import (
	"math/rand/v2"
	"testing"

	"github.com/consensys/gnark-crypto/field/koalabear"
	"github.com/consensys/gnark-crypto/field/koalabear/poseidon2"
	gkrkoalabear "github.com/consensys/gnark/gkr/koalabear"
	"github.com/consensys/gnark/std/internal/keccakref"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProveVerify proves and verifies 2² random permutations in each layout over KoalaBear E6,
// and checks the circuit's limbs against the input lanes and keccakref's output lanes, and its
// booleanity outputs against zero.
func TestProveVerify(t *testing.T) {
	const logNbInstances = 2

	rng := rand.New(rand.NewPCG(1, 2))
	states := make([][25]uint64, 1<<logNbInstances)
	for i := range states {
		for lane := range states[i] {
			states[i][lane] = rng.Uint64()
		}
	}

	for _, tc := range []struct {
		name   string
		layout layout
	}{
		{"threeLevelRounds", threeLevelRounds},
		{"twoLevelRounds", twoLevelRounds},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := cachedKeccakF(t, tc.layout)
			assignment := Assignment[gkrkoalabear.WireAssignment](k, states)

			proof, proverClaims, err := gkrkoalabear.Prove(k.Circuit, k.Schedule, assignment, poseidon2.NewHasher())
			require.NoError(t, err)
			require.NoError(t, proverClaims.Check(assignment))

			// Prove has computed every wire.
			for instanceI, state := range states {
				out := keccakref.KeccakF1600(state)
				for lane := range state {
					for i := range 4 {
						var in, expected koalabear.Element
						in.SetUint64(state[lane] >> (16 * i) & 0xffff)
						expected.SetUint64(out[lane] >> (16 * i) & 0xffff)
						assert.True(t, in.Equal(&assignment[k.InLimbs[lane][i]][instanceI]), "instance %d, input lane %d, limb %d", instanceI, lane, i)
						assert.True(t, expected.Equal(&assignment[k.OutLimbs[lane][i]][instanceI]), "instance %d, output lane %d, limb %d", instanceI, lane, i)
					}
					for z := range 64 {
						assert.True(t, assignment[k.Booleanity[lane][z]][instanceI].IsZero(), "instance %d, lane %d, bit %d", instanceI, lane, z)
					}
				}
			}

			verifierClaims, err := gkrkoalabear.Verify(k.Circuit, k.Schedule, logNbInstances, proof, poseidon2.NewHasher())
			require.NoError(t, err)
			require.NoError(t, verifierClaims.Check(assignment))
		})
	}
}
