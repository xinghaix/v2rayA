package juicity

import (
	"net"
	"testing"
	"time"
)

type noopPacketConn struct {
	addr *net.UDPAddr
}

func (c *noopPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	return min(len(p), 64), c.addr, nil
}
func (c *noopPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	return len(p), nil
}
func (c *noopPacketConn) Close() error                       { return nil }
func (c *noopPacketConn) LocalAddr() net.Addr                { return c.addr }
func (c *noopPacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *noopPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *noopPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func BenchmarkPacketConnAdapterReadWrite(b *testing.B) {
	pc := &noopPacketConn{addr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 443}}
	adapter := &packetConnAdapter{pc: pc}
	buf := make([]byte, 128)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := adapter.ReadFrom(buf); err != nil {
			b.Fatal(err)
		}
		if _, err := adapter.WriteTo(buf[:64], "198.51.100.10:443"); err != nil {
			b.Fatal(err)
		}
	}
}
