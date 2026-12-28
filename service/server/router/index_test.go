package router

import (
	"net"
	"net/http"
	"reflect"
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

