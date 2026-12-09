package maptocurve_increment

import (
	"math/big"
	"math/rand"
	"testing"

	bn254fp "github.com/consensys/gnark-crypto/ecc/bn254/fp"
	secp256k1fp "github.com/consensys/gnark-crypto/ecc/secp256k1/fp"
)

// cbrtSearchBN254 is the search of yIncrementBN254 by cube roots alone,
// without the cubic residue symbol, as a reference.
func cbrtSearchBN254(msg *big.Int) (uint64, bn254fp.Element, bool) {
	var m, t, yBase, b bn254fp.Element
	m.SetBigInt(msg)
	t.SetUint64(T)
	yBase.Mul(&m, &t)
	b.SetUint64(3)
	for k := uint64(0); k < T; k++ {
		var kk, y, rhs, x bn254fp.Element
		kk.SetUint64(k)
		y.Add(&yBase, &kk)
		rhs.Square(&y)
		rhs.Sub(&rhs, &b)
		if x.Cbrt(&rhs) != nil {
			return k, x, true
		}
	}
	var zero bn254fp.Element
	return 0, zero, false
}

func randomMessages(n int, modulus *big.Int) []*big.Int {
	r := rand.New(rand.NewSource(1)) //#nosec G404 -- Fixed seed for reproducible tests and benchmarks.
	msgs := make([]*big.Int, n)
	for i := range msgs {
		msgs[i] = new(big.Int).Rand(r, modulus)
	}
	return msgs
}

func TestYIncrementBN254MatchesCbrtSearch(t *testing.T) {
	msgs := randomMessages(2000, bn254fp.Modulus())
	msgs = append(msgs, big.NewInt(0), big.NewInt(1))
	for _, msg := range msgs {
		out := []*big.Int{new(big.Int), new(big.Int)}
		if err := yIncrementBN254(msg, out); err != nil {
			t.Fatal(err)
		}
		k, x, ok := cbrtSearchBN254(msg)
		if !ok {
			t.Fatalf("msg %s: no k", msg)
		}
		if out[0].Uint64() != k || out[1].Cmp(x.BigInt(new(big.Int))) != 0 {
			t.Fatalf("msg %s: hint (%s, %s), reference (%d, %s)", msg, out[0], out[1], k, x.String())
		}
	}
}

func BenchmarkYIncrementBN254(b *testing.B) {
	benchmarkYIncrement(b, bn254fp.Modulus(), yIncrementBN254)
}

func BenchmarkYIncrementSecp256k1(b *testing.B) {
	benchmarkYIncrement(b, secp256k1fp.Modulus(), yIncrementSecp256k1)
}

func benchmarkYIncrement(b *testing.B, modulus *big.Int, hint leafHint) {
	msgs := randomMessages(1024, modulus)
	out := []*big.Int{new(big.Int), new(big.Int)}
	b.ResetTimer()
	for i := range b.N {
		if err := hint(msgs[i%len(msgs)], out); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCbrtSearch is the search without the cubic residue symbol.
func BenchmarkCbrtSearch(b *testing.B) {
	msgs := randomMessages(1024, bn254fp.Modulus())
	b.ResetTimer()
	for i := range b.N {
		if _, _, ok := cbrtSearchBN254(msgs[i%len(msgs)]); !ok {
			b.Fatal("no k")
		}
	}
}

func TestYIncrementSecp256k1MatchesCbrtSearch(t *testing.T) {
	p := secp256k1fp.Modulus()
	msgs := randomMessages(2000, p)
	msgs = append(msgs, big.NewInt(0), big.NewInt(1), new(big.Int).Sub(p, big.NewInt(1)))
	out := []*big.Int{new(big.Int), new(big.Int)}
	one, seven := secp256k1fp.NewElement(1), secp256k1fp.NewElement(7)
	for _, msg := range msgs {
		if err := yIncrementSecp256k1(msg, out); err != nil {
			t.Fatal(err)
		}
		var y, rhs, x secp256k1fp.Element
		y.SetBigInt(new(big.Int).Mul(msg, big.NewInt(T)))
		var k uint64
		for ; k < T; k++ {
			rhs.Square(&y).Sub(&rhs, &seven)
			if x.Cbrt(&rhs) != nil {
				break
			}
			y.Add(&y, &one)
		}
		if k == T || out[0].Uint64() != k || out[1].Cmp(x.BigInt(new(big.Int))) != 0 {
			t.Fatalf("msg %s: hint (%s, %s), reference (%d, %s)", msg, out[0], out[1], k, x.String())
		}
	}
}
