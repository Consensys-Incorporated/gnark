package issue1983

import (
	"testing"

	"github.com/consensys/gnark"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

// constantTermCircuit adds L * R == O through [constraint.BlueprintGenericR1C],
// with a constant on each side of a constraint in turn.
type constantTermCircuit struct {
	X frontend.Variable `gnark:",public"`
	Y frontend.Variable
	Z frontend.Variable
}

func (c *constantTermCircuit) Define(api frontend.API) error {
	var blueprint constraint.BlueprintGenericR1C
	id := api.Compiler().AddBlueprint(&blueprint)
	addR1C := func(l, r, o frontend.Variable) {
		canonical := func(v frontend.Variable) constraint.LinearExpression {
			return api.Compiler().ToCanonicalVariable(v).(constraint.LinearExpression)
		}
		var calldata []uint32
		blueprint.CompressR1C(&constraint.R1C{L: canonical(l), R: canonical(r), O: canonical(o)}, &calldata)
		api.Compiler().AddInstruction(id, calldata)
	}
	addR1C(c.X, 7, c.Y)
	addR1C(7, c.X, c.Y)
	addR1C(c.X, c.Z, 1)
	addR1C(c.X, 0, 0)
	return nil
}

func TestConstantTermsInGenericR1C(t *testing.T) {
	assert := test.NewAssert(t)
	assert.CheckCircuit(
		&constantTermCircuit{},
		test.WithValidAssignment(&constantTermCircuit{X: 1, Y: 7, Z: 1}),
		test.WithInvalidAssignment(&constantTermCircuit{X: 1, Y: 8, Z: 1}),
		test.WithInvalidAssignment(&constantTermCircuit{X: 2, Y: 14, Z: 1}),
		test.WithCurves(gnark.Curves()[0], gnark.Curves()[1:]...),
		test.WithBackends(backend.GROTH16),
		test.NoTestEngine(),
	)
}
