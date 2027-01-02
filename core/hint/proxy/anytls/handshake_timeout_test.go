package anytls

import (
	"context"
	"net"
	"testing"
	"time"

	xray_net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type blackholeDialer struct {
	addr string
}

func (d blackholeDialer) Dial(ctx context.Context, _ xray_net.Destination) (stat.Connection, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, err
	}
	return stat.Connection(c), nil
}

func (d blackholeDialer) DestIpAddress() xray_net.IP                     { return nil }
func (d blackholeDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func TestAnyTLSHandshakeRespectsContextTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Accept TCP connections but never speak TLS (simulates blackholed ServerHello).
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	defer func() {
		for {
			select {
			case c := <-accepted:
				_ = c.Close()
			default:
				return
			}
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := xray_net.PortFromString(portStr)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(context.Background(), &ClientConfig{
		Address:  host,
		Port:     uint32(port),
		Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	sc, err := client.getOrCreateSessionClient(blackholeDialer{addr: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = sc.CreateStream(ctx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected TLS handshake timeout error against blackhole server")
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("anytls handshake ignored ctx timeout: took %v", elapsed)
	}
}
