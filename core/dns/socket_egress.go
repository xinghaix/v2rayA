package dns

import (
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// DirectSocketControl applies the platform's direct-bypass socket option
// (SO_MARK=0x80 on Linux, egress interface binding on macOS/Windows) so
// service-owned probe sockets bypass transparent proxy / TUN interception.
func DirectSocketControl(network, address string, c syscall.RawConn) error {
	return markFd(network, address, c)
}

type egressIfaceCacheEntry struct {
	name      string
	index     int
	ok        bool
	expiresAt int64
}

// egressInterface is the interface the module's own upstream sockets are
// bound to on platforms without SO_MARK. With a TUN holding the default
// route, an unbound socket would send the module's upstream queries into
// the TUN, where the core's port-53 interception would hand them straight
// back to this module. Empty means unbound.
var (
	egressInterface  atomic.Pointer[string]
	egressIfaceCache atomic.Pointer[egressIfaceCacheEntry]
)

// SetEgressInterface records the physical interface for later dialers; the
// module calls it from Start with its configuration.
func SetEgressInterface(name string) {
	egressInterface.Store(&name)
	egressIfaceCache.Store(nil)
}

// egressInterfaceIndex resolves the configured interface, or returns 0 and
// false when none is configured or it does not exist.
func egressInterfaceIndex() (int, bool) {
	p := egressInterface.Load()
	if p == nil || *p == "" {
		return 0, false
	}
	name := *p
	now := time.Now().UnixNano()
	if cached := egressIfaceCache.Load(); cached != nil && cached.name == name && now < cached.expiresAt {
		return cached.index, cached.ok
	}
	iface, err := net.InterfaceByName(name)
	entry := &egressIfaceCacheEntry{
		name:      name,
		expiresAt: now + int64(5*time.Second),
	}
	if err == nil {
		entry.index = iface.Index
		entry.ok = true
	}
	egressIfaceCache.Store(entry)
	return entry.index, entry.ok
}

// isIPv6Address decides which family's interface-binding option a dial to
// address needs, from the address itself when it parses and from the
// network name otherwise.
func isIPv6Address(network, address string) bool {
	if ap, err := netip.ParseAddrPort(address); err == nil {
		return ap.Addr().Unmap().Is6()
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		if a, err := netip.ParseAddr(host); err == nil {
			return a.Unmap().Is6()
		}
	}
	return strings.HasSuffix(network, "6")
}
