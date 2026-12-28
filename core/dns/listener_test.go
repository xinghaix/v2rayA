package dns

import (
	"context"
	"net"
	"testing"
	"time"
)

type noopDNSHandler struct{}

func (noopDNSHandler) HandleQuery(context.Context, *DnsQuery) (*DnsResponse, error) {
	return &DnsResponse{}, nil
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func TestDnsListenerPartialBindFailureCleansUpWithoutDeadlock(t *testing.T) {
	// Occupy both UDP and TCP on one address so ExtraListenAddrs[1] fails to bind.
	occupiedTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupiedTCP.Close()
	occupiedAddr := occupiedTCP.Addr().String()

	firstAddr := freeLocalAddr(t)
	secondAddr := freeLocalAddr(t)

	listener := NewDnsListener(&DnsListenerConfig{
		ListenAddr:       firstAddr,
		ExtraListenAddrs: []string{secondAddr, occupiedAddr},
		Timeout:          2,
	}, noopDNSHandler{})

	done := make(chan error, 1)
	go func() {
		done <- listener.Start()
	}()

	select {
	case err := <-done:
		if err == nil {
			_ = listener.Stop()
			t.Fatal("Start() succeeded despite occupied extra listen address")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start() deadlocked while cleaning up partial bind failure")
	}

	// Previously bound primary and extra addresses must have been released.
	for _, addr := range []string{firstAddr, secondAddr} {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatalf("UDP socket on %s leaked after failed Start(): %v", addr, err)
		}
		_ = pc.Close()
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("TCP socket on %s leaked after failed Start(): %v", addr, err)
		}
		_ = ln.Close()
	}
}

func TestDnsListenerImmediateStopDoesNotRace(t *testing.T) {
	for i := 0; i < 10; i++ {
		addr := freeLocalAddr(t)
		listener := NewDnsListener(&DnsListenerConfig{
			ListenAddr: addr,
			Timeout:    2,
		}, noopDNSHandler{})
		if err := listener.Start(); err != nil {
			t.Fatalf("iteration %d Start() failed: %v", i, err)
		}
		done := make(chan error, 1)
		go func() {
			done <- listener.Stop()
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("iteration %d Stop() returned error: %v", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("iteration %d Stop() deadlocked right after Start()", i)
		}
	}
}
