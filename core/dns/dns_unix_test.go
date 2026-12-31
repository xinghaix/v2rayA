//go:build !js && !windows

package dns

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

type errReader struct {
	data string
	read bool
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if !r.read && len(r.data) > 0 {
		r.read = true
		n := copy(p, r.data)
		return n, nil
	}
	return 0, r.err
}

func TestParseSystemDNS(t *testing.T) {
	content := strings.Join([]string{
		"# comment",
		"search example.local",
		"nameserver 1.1.1.1",
		"nameserver invalid-ip",
		"nameserver 2606:4700:4700::1111",
		"nameserver",
	}, "\n")

	servers, err := parseSystemDNS(strings.NewReader(content))
	if err != nil {
		t.Fatalf("parseSystemDNS error = %v", err)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("1.1.1.1:53"),
		netip.MustParseAddrPort("[2606:4700:4700::1111]:53"),
	}
	if len(servers) != len(want) {
		t.Fatalf("servers = %v, want %v", servers, want)
	}
	for i := range want {
		if servers[i] != want[i] {
			t.Fatalf("servers[%d] = %v, want %v", i, servers[i], want[i])
		}
	}
}

func TestParseSystemDNSScannerError(t *testing.T) {
	readErr := errors.New("read failed")
	servers, err := parseSystemDNS(&errReader{err: readErr})
	if !errors.Is(err, readErr) {
		t.Fatalf("parseSystemDNS err = %v, want %v", err, readErr)
	}
	if len(servers) != 0 {
		t.Fatalf("servers = %v, want empty", servers)
	}
}
