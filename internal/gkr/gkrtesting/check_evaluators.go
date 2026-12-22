package gkrtesting

import (
	"math/big"
	"slices"
	"testing"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/gkr"
	"github.com/consensys/gnark/internal/gkr/gkrcore"
	"github.com/consensys/gnark/internal/utils"
	"github.com/stretchr/testify/require"
)

// ResultReadTwiceGate is a gate of two inputs, x and y, computing p + x + p with p = x·y.
func ResultReadTwiceGate(api gkr.GateAPI, in ...frontend.Variable) frontend.Variable {
	p := api.Mul(in[0], in[1])
	return api.Add(p, in[0], p)
}

// BlockEvaluator evaluates a gate over a block of instances, given as one vector per input.
type BlockEvaluator[V any] interface {
	PushInput(V)
	Evaluate(top ...V) V
}

// CheckEvaluators compiles the gates of MiMCCircuit and Poseidon2Circuit, ConstantPositionsGate and
// ResultReadTwiceGate for field, and requires the evaluators newEvaluator returns to agree, on random
// inputs, with the gate functions evaluated by elementAPI.
func CheckEvaluators[V ~[]E, E any, PE element[E]](t *testing.T, field gkr.Field, newEvaluator func(gate gkr.GateBytecode, blockSize int) BlockEvaluator[V]) {

	type gate struct {
		f    gkr.GateFunction
		nbIn int
	}
	gates := []gate{{ResultReadTwiceGate, 2}, {ConstantPositionsGate, 2}}
	for _, circuit := range []gkrcore.RawCircuit{MiMCCircuit(3), Poseidon2Circuit(2, 2)} {
		for _, wire := range circuit {
			if wire.Gate != nil {
				gates = append(gates, gate{wire.Gate, len(wire.Inputs)})
			}
		}
	}

	const maxBlockSize = 64
	for gateI, g := range gates {
		compiled, err := gkrcore.CompileGateFunction(g.f, g.nbIn, field)
		require.NoError(t, err)
		evaluator := newEvaluator(compiled.Evaluate, maxBlockSize)

		// a single instance, a full block, and a block that is not a multiple of 16
		for _, n := range []int{1, maxBlockSize, 37} {
			in := make([]V, g.nbIn)
			for i := range in {
				in[i] = make(V, n)
				for j := range in[i] {
					_, err := PE(&in[i][j]).SetRandom()
					require.NoError(t, err)
				}
			}

			evaluator.PushInput(in[0])
			res := evaluator.Evaluate(in[1:]...)
			require.Len(t, res, n)

			vars := make([]frontend.Variable, g.nbIn)
			for j := range res {
				for i := range vars {
					vars[i] = in[i][j]
				}
				want := g.f(elementAPI[E, PE]{}, vars...).(E)
				require.True(t, PE(&want).Equal(&res[j]), "gate %d, block of %d, instance %d", gateI, n, j)
			}
		}
	}
}

// element is the arithmetic of a pointer to a field element of type E.
type element[E any] interface {
	*E
	Add(x, y *E) *E
	Sub(x, y *E) *E
	Mul(x, y *E) *E
	SetBigInt(*big.Int) *E
	SetRandom() (*E, error)
	Equal(*E) bool
}

// elementAPI is a gkr.GateAPI over field elements. Its variables are of type E. Any other literal is
// a constant, converted by SetBigInt.
type elementAPI[E any, PE element[E]] struct{}

func (elementAPI[E, PE]) element(v frontend.Variable) E {
	if e, ok := v.(E); ok {
		return e
	}
	var res E
	c := utils.FromInterface(v)
	PE(&res).SetBigInt(&c)
	return res
}

// fold applies op from left to right: op(op(i1, i2), in[0]), and so on.
func (api elementAPI[E, PE]) fold(op func(z PE, x, y *E) *E, i1, i2 frontend.Variable, in []frontend.Variable) frontend.Variable {
	res := api.element(i1)
	for _, v := range append([]frontend.Variable{i2}, in...) {
		y := api.element(v)
		var z E
		op(&z, &res, &y)
		res = z
	}
	return res
}

func (api elementAPI[E, PE]) Add(i1, i2 frontend.Variable, in ...frontend.Variable) frontend.Variable {
	return api.fold(PE.Add, i1, i2, in)
}

func (api elementAPI[E, PE]) Sub(i1, i2 frontend.Variable, in ...frontend.Variable) frontend.Variable {
	return api.fold(PE.Sub, i1, i2, in)
}

func (api elementAPI[E, PE]) Mul(i1, i2 frontend.Variable, in ...frontend.Variable) frontend.Variable {
	return api.fold(PE.Mul, i1, i2, in)
}

func (api elementAPI[E, PE]) Neg(i frontend.Variable) frontend.Variable {
	return api.Sub(0, i)
}

func (api elementAPI[E, PE]) MulAcc(a, b, c frontend.Variable) frontend.Variable {
	return api.Add(a, api.Mul(b, c))
}

func (api elementAPI[E, PE]) SumExp17(a, b, c frontend.Variable) frontend.Variable {
	sum := api.Add(a, b, c)
	return api.Mul(sum, sum, slices.Repeat([]frontend.Variable{sum}, 15)...)
}
