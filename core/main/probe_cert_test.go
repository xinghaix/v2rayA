package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
)

func generateTestSelfSignedCert(t *testing.T, cn string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, hex.EncodeToString(sum[:])
}

func TestRunCertProbeTCPAndQUIC(t *testing.T) {
	if got := cmdProbeCert.Name(); got != "probe-cert" {
		t.Fatalf("cmdProbeCert.Name() = %q, want %q", got, "probe-cert")
	}
	cert, wantHex := generateTestSelfSignedCert(t, "m.ctrip.com")

	t.Run("tcp", func(t *testing.T) {
		ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.(*tls.Conn).Handshake()
		}()

		res, err := runCertProbe(context.Background(), certProbeOptions{
			Network: "tcp",
			Address: ln.Addr().String(),
			SNI:     "m.ctrip.com",
			Timeout: 3 * time.Second,
		})
		if err != nil {
			t.Fatalf("runCertProbe tcp failed: %v", err)
		}
		if res.LeafSHA256 != wantHex || res.ChainSHA256 != wantHex {
			t.Fatalf("got leaf=%s chain=%s, want %s", res.LeafSHA256, res.ChainSHA256, wantHex)
		}
		if res.SystemValid {
			t.Fatalf("self-signed cert must not be systemValid")
		}
	})

	t.Run("quic", func(t *testing.T) {
		pkt, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pkt.Close()
		tr := &quic.Transport{Conn: pkt}
		defer tr.Close()
		ln, err := tr.Listen(&tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h3"},
		}, &quic.Config{DisablePathManager: true})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept(context.Background())
			if err == nil {
				defer c.CloseWithError(0, "")
			}
		}()

		res, err := runCertProbe(context.Background(), certProbeOptions{
			Network: "quic",
			Address: pkt.LocalAddr().String(),
			SNI:     "m.ctrip.com",
			ALPN:    []string{"h3"},
			Timeout: 3 * time.Second,
		})
		if err != nil {
			t.Fatalf("runCertProbe quic failed: %v", err)
		}
		if res.LeafSHA256 != wantHex || res.ChainSHA256 != wantHex {
			t.Fatalf("got leaf=%s chain=%s, want %s", res.LeafSHA256, res.ChainSHA256, wantHex)
		}
		if res.SystemValid {
			t.Fatalf("self-signed cert must not be systemValid")
		}
	})

	t.Run("quic_salamander", func(t *testing.T) {
		const psk = "test-salamander-psk"
		pkt, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pkt.Close()
		ob, err := salamander.NewSalamanderObfuscator([]byte(psk))
		if err != nil {
			t.Fatal(err)
		}
		wrapped := &salamanderProbeConn{PacketConn: pkt, obfs: ob}
		tr := &quic.Transport{Conn: wrapped}
		defer tr.Close()
		ln, err := tr.Listen(&tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h3"},
		}, &quic.Config{DisablePathManager: true})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept(context.Background())
			if err == nil {
				defer c.CloseWithError(0, "")
			}
		}()

		res, err := runCertProbe(context.Background(), certProbeOptions{
			Network:      "quic",
			Address:      pkt.LocalAddr().String(),
			SNI:          "m.ctrip.com",
			ALPN:         []string{"h3"},
			Obfs:         "salamander",
			ObfsPassword: psk,
			Timeout:      3 * time.Second,
		})
		if err != nil {
			t.Fatalf("runCertProbe quic+salamander failed: %v", err)
		}
		if res.LeafSHA256 != wantHex {
			t.Fatalf("got leaf=%s, want %s", res.LeafSHA256, wantHex)
		}
	})
}
