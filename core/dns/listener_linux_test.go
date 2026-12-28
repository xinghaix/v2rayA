//go:build linux

package dns

import (
	"net"
	"syscall"
	"testing"
)

func getSocketMark(t *testing.T, sc syscall.Conn) int {
	t.Helper()
	raw, err := sc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var mark int
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		mark, optErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, 36)
	}); err != nil {
		t.Fatalf("raw.Control: %v", err)
	}
	if optErr != nil {
		t.Fatalf("getsockopt(SO_MARK): %v", optErr)
	}
	return mark
}

func canSetSocketMark() bool {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer pc.Close()
	raw, err := pc.(*net.UDPConn).SyscallConn()
	if err != nil {
		return false
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = setSocketMark(fd)
	}); err != nil {
		return false
	}
	return setErr == nil
}

func TestDnsListenerSetsSocketMarkOnLinux(t *testing.T) {
	if listenerListenConfig().Control == nil {
		t.Fatal("listenerListenConfig().Control must not be nil")
	}

	addr := freeLocalAddr(t)
	listener := NewDnsListener(&DnsListenerConfig{
		ListenAddr: addr,
		Timeout:    2,
	}, noopDNSHandler{})
	if err := listener.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer func() {
		if err := listener.Stop(); err != nil {
			t.Fatalf("Stop() failed: %v", err)
		}
	}()

	if !canSetSocketMark() {
		t.Log("skipping SO_MARK value check without CAP_NET_ADMIN; verified unprivileged Start() succeeds")
		return
	}
	if len(listener.servers) != 1 {
		t.Fatalf("expected 1 listener pair, got %d", len(listener.servers))
	}
	udpMark := getSocketMark(t, listener.servers[0].udp.PacketConn.(*net.UDPConn))
	if udpMark != 0x80 {
		t.Fatalf("UDP listener SO_MARK = 0x%x, want 0x80", udpMark)
	}
	tcpMark := getSocketMark(t, listener.servers[0].tcp.Listener.(*net.TCPListener))
	if tcpMark != 0x80 {
		t.Fatalf("TCP listener SO_MARK = 0x%x, want 0x80", tcpMark)
	}
}
