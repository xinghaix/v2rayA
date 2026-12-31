package router

import (
	"bytes"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHTTPServerTimeouts(t *testing.T) {
	server := newHTTPServer(http.NotFoundHandler())
	if server.ReadHeaderTimeout != 10*time.Second || server.IdleTimeout != 120*time.Second {
		t.Fatalf("timeouts = read header %v, idle %v", server.ReadHeaderTimeout, server.IdleTimeout)
	}
	if server.ReadTimeout != 0 {
		t.Fatalf("read timeout = %v, want zero for streaming endpoints", server.ReadTimeout)
	}
}

func TestHTTPServerParsingLimits(t *testing.T) {
	var queryErr error
	var implicitFormVal string
	server := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/query":
			queryErr = r.ParseQuery()
			if queryErr != nil {
				http.Error(w, queryErr.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/multipart":
			implicitFormVal = r.FormValue("k")
			w.WriteHeader(http.StatusOK)
		}
	}))

	if server.MaxHeaderValueCount != 256 {
		t.Fatalf("MaxHeaderValueCount = %d, want 256", server.MaxHeaderValueCount)
	}
	if !server.DisableImplicitMultipartForm {
		t.Fatal("DisableImplicitMultipartForm = false, want true")
	}
	if server.QueryLimits.MaxValueCount != 1000 {
		t.Fatalf("QueryLimits.MaxValueCount = %d, want 1000", server.QueryLimits.MaxValueCount)
	}
	if server.PostFormLimits.MaxMemory != 16<<20 || server.PostFormLimits.MaxValueCount != 1000 {
		t.Fatalf("PostFormLimits = %+v, want 16MiB / 1000", server.PostFormLimits)
	}
	if server.MultipartFormLimits.MaxMemory != 16<<20 || server.MultipartFormLimits.MaxFileDisk != 32<<20 ||
		server.MultipartFormLimits.MaxPartCount != 64 || server.MultipartFormLimits.MaxHeaderValueCount != 256 {
		t.Fatalf("MultipartFormLimits = %+v", server.MultipartFormLimits)
	}

	// Normal query passes via Go 1.28 Server.HandleRequest (no socket required).
	okRec := httptest.NewRecorder()
	okReq := httptest.NewRequest(http.MethodGet, "http://localhost/query?a=1&b=2", nil)
	if err := server.HandleRequest(okRec, okReq); err != nil {
		t.Fatalf("HandleRequest(ok) error = %v", err)
	}
	if okRec.Code != http.StatusOK || queryErr != nil {
		t.Fatalf("normal query status=%d err=%v, want 200/nil", okRec.Code, queryErr)
	}

	// Query exceeding QueryLimits.MaxValueCount is rejected.
	var sb strings.Builder
	sb.WriteString("http://localhost/query?")
	for i := range 1001 {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString("k")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("=1")
	}
	overRec := httptest.NewRecorder()
	overReq := httptest.NewRequest(http.MethodGet, sb.String(), nil)
	if err := server.HandleRequest(overRec, overReq); err != nil {
		t.Fatalf("HandleRequest(over) error = %v", err)
	}
	if overRec.Code != http.StatusBadRequest || queryErr == nil {
		t.Fatalf("oversized query status=%d err=%v, want 400/non-nil", overRec.Code, queryErr)
	}

	// DisableImplicitMultipartForm prevents FormValue from implicitly parsing multipart bodies.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("k", "secret"); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	mpRec := httptest.NewRecorder()
	mpReq := httptest.NewRequest(http.MethodPost, "http://localhost/multipart", &body)
	mpReq.Header.Set("Content-Type", mw.FormDataContentType())
	if err := server.HandleRequest(mpRec, mpReq); err != nil {
		t.Fatalf("HandleRequest(multipart) error = %v", err)
	}
	if implicitFormVal != "" {
		t.Fatalf("implicit multipart FormValue = %q, want empty", implicitFormVal)
	}
}

func TestListeningURLsSkipsLinkLocalAddresses(t *testing.T) {
	mustCIDR := func(s string) net.Addr {
		ip, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		ipnet.IP = ip
		return ipnet
	}
	addrs := []net.Addr{
		mustCIDR("127.0.0.1/8"),
		mustCIDR("192.168.2.110/24"),
		mustCIDR("169.254.1.10/16"),
		mustCIDR("::1/128"),
		mustCIDR("2408:824e:148:1e00::2b8/64"),
		mustCIDR("fe80::21f5:85d5:ebc1:47fe/64"),
	}
	got := listeningURLs("2017", addrs)
	want := []string{
		"http://127.0.0.1:2017",
		"http://192.168.2.110:2017",
		"http://[::1]:2017",
		"http://[2408:824e:148:1e00::2b8]:2017",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("listeningURLs = %v, want %v", got, want)
	}
}

