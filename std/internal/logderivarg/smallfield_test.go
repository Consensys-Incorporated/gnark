package logderivarg

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/field/babybear"
	"github.com/consensys/gnark-crypto/field/koalabear"
	"github.com/consensys/gnark-crypto/field/mamabear"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/internal/widecommitter"
	"github.com/consensys/gnark/test"
)

// The tests in this file cover the multi-column argument over small fields,
// where the challenge and the row-combination coefficients live in a field
// extension.

// smallFieldTable is a constant two-column table (index, value).
var smallFieldTable = [][2]int64{{0, 42}, {1, 100}, {2, 200}, {3, 300}}

type smallFieldConstTableCircuit struct {
	Q [2]frontend.Variable
}

func (c *smallFieldConstTableCircuit) Define(api frontend.API) error {
	tbl := make(Table, len(smallFieldTable))
	for i := range smallFieldTable {
		tbl[i] = []frontend.Variable{smallFieldTable[i][0], smallFieldTable[i][1]}
	}
	return Build(api, tbl, Table{{c.Q[0], c.Q[1]}})
}

type smallFieldVarTableCircuit struct {
	T [4][2]frontend.Variable
	Q [2]frontend.Variable
}

func (c *smallFieldVarTableCircuit) Define(api frontend.API) error {
	tbl := make(Table, len(c.T))
	for i := range c.T {
		tbl[i] = []frontend.Variable{c.T[i][0], c.T[i][1]}
	}
	return Build(api, tbl, Table{{c.Q[0], c.Q[1]}})
}

// smallFieldRowZeroOneCircuit has the table row (0, 1), which is what
// logderivlookup builds when entries[0] == 1.
type smallFieldRowZeroOneCircuit struct {
	Q [2]frontend.Variable
}

func (c *smallFieldRowZeroOneCircuit) Define(api frontend.API) error {
	return Build(api, Table{{0, 1}, {1, 5}}, Table{{c.Q[0], c.Q[1]}})
}

// fixedCountHint replaces countHint: multiplicity mult on table row `row` and
// zero elsewhere.
func fixedCountHint(row int, mult *big.Int) solver.Hint {
	return func(m *big.Int, _, outputs []*big.Int) error {
		for i := range outputs {
			outputs[i].SetInt64(0)
		}
		outputs[row].Mod(mult, m)
		return nil
	}
}

// nonMemberQuery is a query which is not in smallFieldTable, together with
// multiplicities supplied in place of the honest ones.
type nonMemberQuery struct {
	name string
	q    [2]*big.Int
	hint solver.Hint
}

func nonMemberQueries(m *big.Int) []nonMemberQuery {
	mod := func(v *big.Int) *big.Int { return v.Mod(v, m) }
	k2Inv := new(big.Int).ModInverse(big.NewInt(2), m)
	k := new(big.Int).ModInverse(mod(big.NewInt(1-42)), m)
	k = mod(k.Mul(k, mod(big.NewInt(1-1337))))
	kInv := new(big.Int).ModInverse(k, m)
	return []nonMemberQuery{
		{name: "(2,199)", q: [2]*big.Int{big.NewInt(2), big.NewInt(199)}, hint: fixedCountHint(1, k2Inv)},
		{name: "(0,1337)", q: [2]*big.Int{big.NewInt(0), big.NewInt(1337)}, hint: fixedCountHint(0, kInv)},
	}
}

func smallFieldModuli() []struct {
	name string
	mod  *big.Int
} {
	return []struct {
		name string
		mod  *big.Int
	}{
		{"babybear", babybear.Modulus()},
		{"koalabear", koalabear.Modulus()},
		{"mamabear", mamabear.Modulus()},
	}
}

// isSolvedWideCommitter compiles circuit with the wide-committing SCS builder
// for the field m and checks assignment against it.
func isSolvedWideCommitter(m *big.Int, circuit, assignment frontend.Circuit, opts ...solver.Option) error {
	switch {
	case m.Cmp(babybear.Modulus()) == 0, m.Cmp(koalabear.Modulus()) == 0:
		return isSolvedWideCommitterGeneric[constraint.U32](m, circuit, assignment, opts...)
	case m.Cmp(mamabear.Modulus()) == 0:
		return isSolvedWideCommitterGeneric[constraint.U64W1](m, circuit, assignment, opts...)
	}
	return fmt.Errorf("unsupported field %s", m)
}

func isSolvedWideCommitterGeneric[E constraint.Element](m *big.Int, circuit, assignment frontend.Circuit, opts ...solver.Option) error {
	ccs, err := frontend.CompileGeneric(m, widecommitter.From[E](scs.NewBuilder), circuit)
	if err != nil {
		return fmt.Errorf("compile: %w", err)
	}
	w, err := frontend.NewWitness(assignment, m)
	if err != nil {
		return fmt.Errorf("witness: %w", err)
	}
	return ccs.IsSolved(w, opts...)
}

func TestSmallFieldNonMemberQueryRejected(t *testing.T) {
	countHintID := solver.GetHintID(countHint)
	for _, f := range smallFieldModuli() {
		for _, nq := range nonMemberQueries(f.mod) {
			q := [2]frontend.Variable{nq.q[0], nq.q[1]}
			varAssignment := &smallFieldVarTableCircuit{Q: q}
			for i := range smallFieldTable {
				varAssignment.T[i] = [2]frontend.Variable{smallFieldTable[i][0], smallFieldTable[i][1]}
			}
			cases := []struct {
				name                string
				circuit, assignment frontend.Circuit
			}{
				{"const", &smallFieldConstTableCircuit{}, &smallFieldConstTableCircuit{Q: q}},
				{"var", &smallFieldVarTableCircuit{}, varAssignment},
			}
			for _, c := range cases {
				t.Run(fmt.Sprintf("%s/%s/%s/engine", f.name, nq.name, c.name), func(t *testing.T) {
					err := test.IsSolved(c.circuit, c.assignment, f.mod, test.WithReplacementHint(countHintID, nq.hint))
					if err == nil {
						t.Fatal("non-member query accepted")
					}
				})
				t.Run(fmt.Sprintf("%s/%s/%s/scs-widecommitter", f.name, nq.name, c.name), func(t *testing.T) {
					err := isSolvedWideCommitter(f.mod, c.circuit, c.assignment, solver.OverrideHint(countHintID, nq.hint))
					if err == nil {
						t.Fatal("non-member query accepted")
					}
				})
			}
		}
	}
}

func TestSmallFieldTableRowZeroOne(t *testing.T) {
	for _, f := range smallFieldModuli() {
		for _, q := range [][2]frontend.Variable{{0, 1}, {1, 5}} {
			assignment := &smallFieldRowZeroOneCircuit{Q: q}
			t.Run(fmt.Sprintf("%s/(%v,%v)/engine", f.name, q[0], q[1]), func(t *testing.T) {
				if err := test.IsSolved(&smallFieldRowZeroOneCircuit{}, assignment, f.mod); err != nil {
					t.Fatalf("honest lookup rejected: %v", err)
				}
			})
			t.Run(fmt.Sprintf("%s/(%v,%v)/scs-widecommitter", f.name, q[0], q[1]), func(t *testing.T) {
				if err := isSolvedWideCommitter(f.mod, &smallFieldRowZeroOneCircuit{}, assignment); err != nil {
					t.Fatalf("honest lookup rejected: %v", err)
				}
			})
		}
	}
}

// TestSmallFieldHonestQuery is a sanity check that the circuits are
// satisfiable with an honest query and honest multiplicities.
func TestSmallFieldHonestQuery(t *testing.T) {
	for _, f := range smallFieldModuli() {
		assignment := &smallFieldConstTableCircuit{Q: [2]frontend.Variable{2, 200}}
		if err := test.IsSolved(&smallFieldConstTableCircuit{}, assignment, f.mod); err != nil {
			t.Fatalf("%s: honest lookup rejected on engine: %v", f.name, err)
		}
		if err := isSolvedWideCommitter(f.mod, &smallFieldConstTableCircuit{}, assignment); err != nil {
			t.Fatalf("%s: honest lookup rejected on scs: %v", f.name, err)
		}
	}
}
