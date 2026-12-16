package backend_test

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/stretchr/testify/require"
)

// These preimages contain only the length-prefixed domain, zero integers and
// infinity points. In particular the two BLS curves have identical bodies.
func TestVerifyingKeyHashDomains(t *testing.T) {
	for _, tc := range []struct {
		curve          ecc.ID
		groth16, plonk string
	}{
		{ecc.BN254, "a5393bf3d54a48f84521698eaa82f76ad28a359c58c59ca7cb09cb7a17488c18", "0515ba8a63cb4f375bcf788ef796d99fa17066b97cbb9dd3924f8270751008bd"},
		{ecc.BLS12_381, "012975de5ebf88176537cad0a48ba7e30046ee301ca0feadb661c1d751b0155a", "cb029c4152c7205ba8fb5a769b2f6fd50396a2dbfc5cb717995106a2f7e0faec"},
		{ecc.BLS12_377, "87e0cb68e62b0735f3d37282281af33a67a7dc35ae5417ddaeb8813ae214d947", "af6878d1a50eeddfd87159570a4bc0b6b7356fc240a03e02ed15831cede65935"},
		{ecc.BW6_761, "1e58791799b4c0866174b2d141ef6e4c6708347ed352892054ca58194a23ec28", "d10f8aaf4de3562b1c7cb3e1e465da7ea45907bee46b2f23126767bbf9a3c7e4"},
	} {
		t.Run(tc.curve.String(), func(t *testing.T) {
			require.Equal(t, tc.groth16, fmt.Sprintf("%x", groth16.NewVerifyingKey(tc.curve).Hash()))
			require.Equal(t, tc.plonk, fmt.Sprintf("%x", plonk.NewVerifyingKey(tc.curve).Hash()))
		})
	}
}
