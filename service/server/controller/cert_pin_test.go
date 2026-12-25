package controller

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
)

func startControllerTestTLSServer(t *testing.T, cn string) (string, int, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	_, _ = fmt.Sscanf(pStr, "%d", &port)
	return h, port, hex.EncodeToString(sum[:])
}

func TestPostCertPinRefreshNodeAndProbeEndpoints(t *testing.T) {
	router := setupSubscriptionControllerTest(t)
	router.POST("/api/certPin/refresh", PostCertPinRefresh)

	host, port, wantHash := startControllerTestTLSServer(t, "m.ctrip.com")
	obj, err := serverObj.NewFromLink("trojan", fmt.Sprintf("trojan://pw@%s:%d?sni=m.ctrip.com&allowInsecure=1#ctrl-iepl", host, port))
	if err != nil {
		t.Fatal(err)
	}
	if err := configure.AppendSubscriptions([]*configure.SubscriptionRaw{{
		Address: "https://flower.example/sub",
		Servers: []configure.ServerRaw{{ServerObj: obj}},
	}}); err != nil {
		t.Fatal(err)
	}

	// 1. Refresh a subscription node by which: saves pin and returns updated touch.
	body := fmt.Sprintf(`{"which":{"_type":"subscriptionServer","sub":0,"id":1}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/certPin/refresh", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("node refresh status=%d body=%s", rec.Code, rec.Body.String())
	}
	var nodeResp struct {
		Code string `json:"code"`
		Data struct {
			CertPin struct {
				SHA256      string `json:"sha256"`
				Status      string `json:"status"`
				SystemValid bool   `json:"systemValid"`
				Changed     bool   `json:"changed"`
			} `json:"certPin"`
			Touch struct {
				Subscriptions []struct {
					Servers []struct {
						SkipCertVerify bool   `json:"skipCertVerify"`
						AutoPinnedCert string `json:"autoPinnedCert"`
					} `json:"servers"`
				} `json:"subscriptions"`
			} `json:"touch"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &nodeResp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if nodeResp.Code != "SUCCESS" || nodeResp.Data.CertPin.SHA256 != wantHash || !nodeResp.Data.CertPin.Changed {
		t.Fatalf("unexpected certPin response: %+v", nodeResp)
	}
	if got := nodeResp.Data.Touch.Subscriptions[0].Servers[0].AutoPinnedCert; got != wantHash {
		t.Fatalf("touch autoPinnedCert = %q, want %q", got, wantHash)
	}

	// 2. Probe-only endpoint mode (used by standalone ServerDialog fetch button).
	probeBody := fmt.Sprintf(`{"address":%q,"port":%d,"sni":"m.ctrip.com","protocol":"trojan"}`, host, port)
	req2 := httptest.NewRequest(http.MethodPost, "/api/certPin/refresh", bytes.NewBufferString(probeBody))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("probe status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var probeResp struct {
		Code string `json:"code"`
		Data struct {
			CertPin struct {
				SHA256 string `json:"sha256"`
			} `json:"certPin"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &probeResp); err != nil {
		t.Fatalf("unmarshal probe response: %v", err)
	}
	if probeResp.Code != "SUCCESS" || probeResp.Data.CertPin.SHA256 != wantHash {
		t.Fatalf("unexpected probe response: %+v", probeResp)
	}

	// 3. Invalid which returns FAIL + BAD_REQUEST errorCode.
	req3 := httptest.NewRequest(http.MethodPost, "/api/certPin/refresh", bytes.NewBufferString(`{"which":{"_type":"subscription","id":1}}`))
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, req3)
	var errResp struct {
		Code      string `json:"code"`
		ErrorCode string `json:"errorCode"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("unmarshal error response: %v (%s)", err, rec3.Body.String())
	}
	if errResp.Code != "FAIL" || errResp.ErrorCode != "BAD_REQUEST" {
		t.Fatalf("expected FAIL/BAD_REQUEST for invalid which, got %+v (%s)", errResp, rec3.Body.String())
	}
}
