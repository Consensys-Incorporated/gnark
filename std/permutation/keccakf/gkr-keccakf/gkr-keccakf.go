// Package gkr_keccakf builds the GKR circuit of the Keccak-f[1600] permutation, for proving many
// permutations at once with the backends of gkr/<field>.
package gkr_keccakf

import (
	"encoding/binary"
	"io"
	"math"

	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/gkr"
	"github.com/consensys/gnark/gkr/gkrapi"
	"github.com/consensys/gnark/internal/gkr/gkrcore"
	"github.com/fxamacker/cbor/v2"
)

// KeccakF is the GKR circuit of the Keccak-f[1600] permutation, one permutation per instance. Lane
// x + 5y of a state holds the bits A[x, y, z] for z = 0, …, 63, bit z being the coefficient of 2ᶻ.
//
// Build the circuit with New and the assignment with Assignment, then prove and verify with the
// Prove and Verify of the gkr/<field> backend for the field given to New. The number of instances
// must be a power of 2, at least 2; padding is the caller's job. Besides the claims on In, which
// it checks against the input bits, the caller must check the claims on Booleanity against zero,
// and those on InLimbs and OutLimbs against the 16-bit limbs of the input and output lanes.
type KeccakF struct {
	Circuit    gkrapi.Circuit
	Schedule   constraint.GkrProvingSchedule // the default schedule of gkrapi.Compile, consolidating every input and output
	In         [25][64]gkr.Variable          // In[x+5y][z] is the input bit A[x, y, z]
	Booleanity [25][64]gkr.Variable          // Booleanity[l][z] is b(1 - b) for b = In[l][z], exported and zero
	InLimbs    [25][4]gkr.Variable           // InLimbs[l][i] is bits 16i to 16i+15 of input lane l as an integer, exported
	OutLimbs   [25][4]gkr.Variable           // OutLimbs[l][i] is bits 16i to 16i+15 of output lane l as an integer, exported
}

// layout selects how the steps of a round are assigned to levels.
type layout int

const (
	threeLevelRounds layout = iota // three levels per round: C, then θ, then χ with ι
	twoLevelRounds                 // two levels per round: D, then θ, χ and ι composed
)

const nbRounds = 24

// roundConstants holds RC_r, the 64-bit constant that ι adds to lane 0 in round r.
var roundConstants = [nbRounds]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
	0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
	0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// rotations holds, at index x + 5y, the offset by which ρ rotates lane x + 5y.
var rotations = [25]int{
	0, 1, 62, 28, 27,
	36, 44, 6, 55, 20,
	3, 10, 43, 25, 39,
	41, 45, 15, 21, 8,
	18, 2, 61, 56, 14,
}

// New builds the circuit and compiles it for field, whose characteristic must not be 2.
func New(field gkr.Field) (*KeccakF, error) {
	return newKeccakF(field, threeLevelRounds)
}

func newKeccakF(field gkr.Field, l layout) (*KeccakF, error) {
	api := gkrapi.New()
	var k KeccakF

	for lane := range k.In {
		for z := range k.In[lane] {
			k.In[lane][z] = api.NewInput()
		}
	}
	for lane := range k.In {
		for z := range k.In[lane] {
			k.Booleanity[lane][z] = api.Gate(booleanityGate, k.In[lane][z])
		}
	}

	state := k.In
	for r := range nbRounds {
		switch l {
		case threeLevelRounds:
			state = threeLevelRound(api, state, r)
		case twoLevelRounds:
			state = twoLevelRound(api, state, r)
		}
	}

	for lane := range state {
		for i := range k.OutLimbs[lane] {
			k.OutLimbs[lane][i] = api.Gate(limbGate, state[lane][16*i:16*i+16]...)
		}
	}
	for lane := range k.In {
		for i := range k.InLimbs[lane] {
			k.InLimbs[lane][i] = api.Gate(limbGate, k.In[lane][16*i:16*i+16]...)
		}
	}
	for lane := range k.In {
		api.Export(k.Booleanity[lane][:]...)
		api.Export(k.InLimbs[lane][:]...)
		api.Export(k.OutLimbs[lane][:]...)
	}

	circuit, schedule, err := api.Compile(field, gkrapi.ConsolidateAll)
	if err != nil {
		return nil, err
	}
	k.Circuit = circuit
	k.Schedule = schedule
	return &k, nil
}

// serializedKeccakF is the part of a KeccakF that WriteTo writes.
type serializedKeccakF struct {
	Circuit    gkrapi.Circuit
	In         [25][64]gkr.Variable
	Booleanity [25][64]gkr.Variable
	InLimbs    [25][4]gkr.Variable
	OutLimbs   [25][4]gkr.Variable
}

// WriteTo writes k to w, without its schedule: the length of the encoding as a little-endian
// uint64, then the CBOR encoding of the circuit and the wires. It returns the number of bytes
// written.
func (k *KeccakF) WriteTo(w io.Writer) (int64, error) {
	enc, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		return 0, err
	}
	data, err := enc.Marshal(serializedKeccakF{
		Circuit:    k.Circuit,
		In:         k.In,
		Booleanity: k.Booleanity,
		InLimbs:    k.InLimbs,
		OutLimbs:   k.OutLimbs,
	})
	if err != nil {
		return 0, err
	}
	if err = binary.Write(w, binary.LittleEndian, uint64(len(data))); err != nil {
		return 0, err
	}
	n, err := w.Write(data)
	return 8 + int64(n), err
}

// ReadFrom reads into k what WriteTo wrote, and computes the schedule as New does. It returns the
// number of bytes read.
func (k *KeccakF) ReadFrom(r io.Reader) (int64, error) {
	var length uint64
	if err := binary.Read(r, binary.LittleEndian, &length); err != nil {
		return 0, err
	}
	data := make([]byte, length)
	n, err := io.ReadFull(r, data)
	if err != nil {
		return 8 + int64(n), err
	}
	dec, err := cbor.DecOptions{
		MaxArrayElements: math.MaxInt32,
		MaxMapPairs:      math.MaxInt32,
	}.DecMode()
	if err != nil {
		return 8 + int64(n), err
	}
	var s serializedKeccakF
	if err = dec.Unmarshal(data, &s); err != nil {
		return 8 + int64(n), err
	}
	schedule, err := gkrcore.DefaultProvingSchedule(s.Circuit, gkrapi.ConsolidateAll)
	if err != nil {
		return 8 + int64(n), err
	}
	*k = KeccakF{
		Circuit:    s.Circuit,
		Schedule:   schedule,
		In:         s.In,
		Booleanity: s.Booleanity,
		InLimbs:    s.InLimbs,
		OutLimbs:   s.OutLimbs,
	}
	return 8 + int64(n), nil
}

// Assignment returns a wire assignment of type W, whose input columns hold the bits of states,
// states[i] being the input of instance i, each bit as the zero value of E or as one; Prove
// computes the rest. The zero value of E must be the field's zero, as it is for the elements of
// gnark-crypto. Only W need be given, as in Assignment[gkrkoalabear.WireAssignment](k, states).
func Assignment[W ~[]C, C ~[]E, E any, PE interface {
	*E
	SetOne() *E
}](k *KeccakF, states [][25]uint64) W {
	var one E
	PE(&one).SetOne()
	res := make(W, len(k.Circuit))
	for lane := range k.In {
		for z, w := range k.In[lane] {
			column := make(C, len(states))
			for i := range states {
				if states[i][lane]>>z&1 == 1 {
					column[i] = one
				}
			}
			res[w] = column
		}
	}
	return res
}

// bSource returns the lane and the bit of A' that ρ and π move to the bit z of lane x + 5y of B.
func bSource(x, y, z int) (lane, bit int) {
	srcX, srcY := (3*y+x)%5, x
	lane = srcX + 5*srcY
	return lane, (z - rotations[lane] + 64) % 64
}

// flipped returns whether ι flips the bit z of lane l in round r.
func flipped(r, l, z int) bool {
	return l == 0 && roundConstants[r]>>z&1 == 1
}

// threeLevelRound returns the output of round r on the state a, in three levels: the column
// parities C, the output of θ, and the output of χ with ι.
func threeLevelRound(api *gkrapi.API, a [25][64]gkr.Variable, r int) [25][64]gkr.Variable {
	var c [5][64]gkr.Variable
	for x := range c {
		for z := range c[x] {
			c[x][z] = api.Gate(xorGate, a[x][z], a[x+5][z], a[x+10][z], a[x+15][z], a[x+20][z])
		}
	}

	var t [25][64]gkr.Variable
	for lane := range t {
		x := lane % 5
		for z := range t[lane] {
			t[lane][z] = api.Gate(xorGate, a[lane][z], c[(x+4)%5][z], c[(x+1)%5][(z+63)%64])
		}
	}

	var out [25][64]gkr.Variable
	for lane := range out {
		x, y := lane%5, lane/5
		for z := range out[lane] {
			inputs := make([]gkr.Variable, 0, 3)
			for i := range 3 {
				src, bit := bSource((x+i)%5, y, z)
				inputs = append(inputs, t[src][bit])
			}
			gate := chiGate
			if flipped(r, lane, z) {
				gate = chiNotGate
			}
			out[lane][z] = api.Gate(gate, inputs...)
		}
	}
	return out
}

// twoLevelRound returns the output of round r on the state a, in two levels: the values
// D[x, z] = C[x-1, z] ⊕ C[x+1, z-1] of θ, and the composition of θ, χ and ι.
func twoLevelRound(api *gkrapi.API, a [25][64]gkr.Variable, r int) [25][64]gkr.Variable {
	var d [5][64]gkr.Variable
	for x := range d {
		for z := range d[x] {
			inputs := make([]gkr.Variable, 0, 10)
			for y := range 5 {
				inputs = append(inputs, a[(x+4)%5+5*y][z])
			}
			for y := range 5 {
				inputs = append(inputs, a[(x+1)%5+5*y][(z+63)%64])
			}
			d[x][z] = api.Gate(xorGate, inputs...)
		}
	}

	var out [25][64]gkr.Variable
	for lane := range out {
		x, y := lane%5, lane/5
		for z := range out[lane] {
			inputs := make([]gkr.Variable, 0, 6)
			for i := range 3 {
				src, bit := bSource((x+i)%5, y, z)
				inputs = append(inputs, a[src][bit], d[src%5][bit])
			}
			gate := thetaChiGate
			if flipped(r, lane, z) {
				gate = thetaChiNotGate
			}
			out[lane][z] = api.Gate(gate, inputs...)
		}
	}
	return out
}

// xor returns a ⊕ b = a + b - 2ab.
func xor(api gkr.GateAPI, a, b frontend.Variable) frontend.Variable {
	return api.Sub(api.Add(a, b), api.Mul(a, b, 2))
}

// chi returns a ⊕ (¬b ∧ c).
func chi(api gkr.GateAPI, a, b, c frontend.Variable) frontend.Variable {
	return xor(api, a, api.Mul(api.Sub(1, b), c))
}

// xorGate computes the exclusive or of its inputs.
func xorGate(api gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
	res := x[0]
	for _, v := range x[1:] {
		res = xor(api, res, v)
	}
	return res
}

// chiGate computes χ on the bits x[0], x[1], x[2] of B.
func chiGate(api gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
	return chi(api, x[0], x[1], x[2])
}

// chiNotGate computes the negation of chiGate.
func chiNotGate(api gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
	return api.Sub(1, chiGate(api, x...))
}

// thetaChiGate computes χ on the bits x[2i] ⊕ x[2i+1] of B, for i = 0, 1, 2.
func thetaChiGate(api gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
	return chi(api, xor(api, x[0], x[1]), xor(api, x[2], x[3]), xor(api, x[4], x[5]))
}

// thetaChiNotGate computes the negation of thetaChiGate.
func thetaChiNotGate(api gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
	return api.Sub(1, thetaChiGate(api, x...))
}

// booleanityGate computes b(1 - b), which is zero exactly when b is a bit.
func booleanityGate(api gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
	return api.Sub(x[0], api.Mul(x[0], x[0]))
}

// limbGate computes Σᵢ 2ⁱ x[i].
func limbGate(api gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
	terms := make([]frontend.Variable, len(x)-2)
	for i := range terms {
		terms[i] = api.Mul(1<<(i+2), x[i+2])
	}
	return api.Add(x[0], api.Mul(2, x[1]), terms...)
}
