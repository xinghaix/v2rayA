package tlsutil

import (
	"bytes"
	"testing"
)

func BenchmarkVerifyPeerChain(b *testing.B) {
	leaf := bytes.Repeat([]byte{0x30, 0x82, 0x05, 0xa0}, 360) // ~1440B DER cert
	inter := bytes.Repeat([]byte{0x30, 0x82, 0x04, 0x10}, 300)
	chain := [][]byte{leaf, inter}
	leafHash := GenerateChainHash([][]byte{leaf})
	verifier := PinVerifier(leafHash)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := verifier(chain, nil); err != nil {
			b.Fatal(err)
		}
	}
}
