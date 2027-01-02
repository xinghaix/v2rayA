// SPDX-License-Identifier: MPL-2.0
package tunmips

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	xerrors "github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

const (
	sockDiagByFamily      = 20
	inetDiagReqV2Size     = 56
	inetDiagMsgSize       = 72
	inetDiagNoCookie      = ^uint32(0)
	pidNameCacheTTL       = 2 * time.Second
	pidNameCacheSweepTick = 5 * time.Second
)

type pidNameEntry struct {
	name      string
	expiresAt int64
}

type linuxPidNameCache struct {
	mu        sync.Mutex
	entries   map[uint32]pidNameEntry
	lastSweep int64
}

var pidNames = &linuxPidNameCache{
	entries: make(map[uint32]pidNameEntry, 256),
}

func (c *linuxPidNameCache) lookup(pid uint32, pidStr string, now int64) string {
	c.mu.Lock()
	if ent, ok := c.entries[pid]; ok && now < ent.expiresAt {
		c.mu.Unlock()
		return ent.name
	}
	c.mu.Unlock()

	name := normalizeName(processNameFast(pidStr))
	c.mu.Lock()
	if now-c.lastSweep > int64(pidNameCacheSweepTick) {
		for k, v := range c.entries {
			if now >= v.expiresAt {
				delete(c.entries, k)
			}
		}
		c.lastSweep = now
	}
	c.entries[pid] = pidNameEntry{
		name:      name,
		expiresAt: now + int64(pidNameCacheTTL),
	}
	c.mu.Unlock()
	return name
}

type exactSockDiagClient struct {
	mu  sync.Mutex
	fd  int
	seq uint32
	buf [512]byte
}

var exactSockDiag = &exactSockDiagClient{fd: -1}

func (c *exactSockDiagClient) query(proto uint8, family uint8, src, dst netip.AddrPort) (uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.fd < 0 {
		fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_INET_DIAG)
		if err != nil {
			return 0, err
		}
		if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			unix.Close(fd)
			return 0, err
		}
		c.fd = fd
	}

	c.seq++
	seq := c.seq

	var req [unix.SizeofNlMsghdr + inetDiagReqV2Size]byte
	binary.NativeEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:6], sockDiagByFamily)
	binary.NativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(req[8:12], seq)
	// payload (inet_diag_req_v2) starts at offset 16
	p := req[unix.SizeofNlMsghdr:]
	p[0] = family
	p[1] = proto
	binary.NativeEndian.PutUint32(p[4:8], 0xffffffff)
	binary.BigEndian.PutUint16(p[8:10], src.Port())
	binary.BigEndian.PutUint16(p[10:12], dst.Port())
	if family == unix.AF_INET6 {
		s16 := src.Addr().As16()
		d16 := dst.Addr().As16()
		copy(p[12:28], s16[:])
		copy(p[28:44], d16[:])
	} else {
		s4 := src.Addr().Unmap().As4()
		d4 := dst.Addr().Unmap().As4()
		copy(p[12:16], s4[:])
		copy(p[28:32], d4[:])
	}
	binary.NativeEndian.PutUint32(p[48:52], inetDiagNoCookie)
	binary.NativeEndian.PutUint32(p[52:56], inetDiagNoCookie)

	dstAddr := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(c.fd, req[:], 0, dstAddr); err != nil {
		unix.Close(c.fd)
		c.fd = -1
		return 0, err
	}

	for {
		n, _, err := unix.Recvfrom(c.fd, c.buf[:], 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			unix.Close(c.fd)
			c.fd = -1
			return 0, err
		}
		if n < unix.SizeofNlMsghdr {
			return 0, syscall.EINVAL
		}
		msgType := binary.NativeEndian.Uint16(c.buf[4:6])
		msgSeq := binary.NativeEndian.Uint32(c.buf[8:12])
		if msgSeq != seq {
			continue
		}
		if msgType == unix.NLMSG_ERROR {
			if n < unix.SizeofNlMsghdr+4 {
				return 0, syscall.EINVAL
			}
			errno := int32(binary.NativeEndian.Uint32(c.buf[unix.SizeofNlMsghdr : unix.SizeofNlMsghdr+4]))
			if errno == 0 {
				return 0, syscall.ENOENT
			}
			return 0, syscall.Errno(-errno)
		}
		if msgType == sockDiagByFamily && n >= unix.SizeofNlMsghdr+inetDiagMsgSize {
			// idiag_inode sits at offset 68 inside inet_diag_msg (after 16B nlmsghdr).
			return binary.NativeEndian.Uint32(c.buf[unix.SizeofNlMsghdr+68 : unix.SizeofNlMsghdr+72]), nil
		}
		return 0, syscall.ENOENT
	}
}

func exactSocketInode(proto string, flow Flow) (uint32, bool, error) {
	if !flow.Destination.IsValid() || flow.Destination.Port() == 0 {
		return 0, false, nil
	}
	var ipProto uint8
	switch proto {
	case "tcp":
		ipProto = unix.IPPROTO_TCP
	case "udp":
		ipProto = unix.IPPROTO_UDP
	default:
		return 0, false, fmt.Errorf("unknown protocol %q", proto)
	}
	srcAddr := flow.Source.Addr().Unmap()
	dstAddr := flow.Destination.Addr().Unmap()
	if !srcAddr.IsValid() || !dstAddr.IsValid() {
		return 0, false, nil
	}
	src := netip.AddrPortFrom(srcAddr, flow.Source.Port())
	dst := netip.AddrPortFrom(dstAddr, flow.Destination.Port())
	if srcAddr.Is6() {
		inode, err := exactSockDiag.query(ipProto, unix.AF_INET6, src, dst)
		if err == nil && inode != 0 {
			return inode, true, nil
		}
		if errors.Is(err, syscall.ENOENT) {
			return 0, false, nil
		}
		return 0, false, err
	}
	inode, err := exactSockDiag.query(ipProto, unix.AF_INET, src, dst)
	if err == nil && inode != 0 {
		return inode, true, nil
	}
	if errors.Is(err, syscall.ENOENT) {
		// Check dual-stack AF_INET6 socket carrying IPv4-mapped 4-tuple.
		src6 := netip.AddrPortFrom(netip.AddrFrom16(srcAddr.As16()), src.Port())
		dst6 := netip.AddrPortFrom(netip.AddrFrom16(dstAddr.As16()), dst.Port())
		inode6, err6 := exactSockDiag.query(ipProto, unix.AF_INET6, src6, dst6)
		if err6 == nil && inode6 != 0 {
			return inode6, true, nil
		}
		return 0, false, nil
	}
	return 0, false, err
}

// platformOwnerOf asks the kernel for the socket via sock_diag (falling back to
// /proc/net/* when inet_diag is unavailable), then finds the processes whose fd
// tables reference its inode.
func platformOwnerOf(proto string, src netip.AddrPort) ([]owner, error) {
	inode, err := socketInode(proto, src)
	if err != nil {
		return nil, err
	}
	if inode == 0 {
		return nil, nil
	}
	return ownersOfInode(inode)
}

// platformExcluded checks whether the socket behind (proto, flow) belongs to any
// PID in selfPids or any executable basename in names without scanning all
// /proc/<pid>/fd/* symlinks across unrelated processes.
func platformExcluded(proto string, flow Flow, selfPids map[uint32]struct{}, names map[string]struct{}) bool {
	var (
		inode uint32
		ok    bool
		err   error
	)
	if inode, ok, err = exactSocketInode(proto, flow); !ok {
		inode, err = socketInode(proto, flow.Source)
	}
	if err != nil {
		xerrors.LogDebug(context.Background(), "tun-mips: owner of ", proto, " ", flow.Source, " unknown: ", err)
		return false
	}
	if inode == 0 {
		xerrors.LogDebug(context.Background(), "tun-mips: owner of ", proto, " ", flow.Source, " unknown: no socket")
		return false
	}
	return inodeExcluded(inode, selfPids, names)
}

func inodeExcluded(inode uint32, selfPids map[uint32]struct{}, names map[string]struct{}) bool {
	if inode == 0 {
		return false
	}
	target := "socket:[" + strconv.FormatUint(uint64(inode), 10) + "]"

	// Fast path 1: inspect only our own process(es)' fd table (~15-30 FDs).
	for pid := range selfPids {
		if pidHoldsSocketTarget(strconv.FormatUint(uint64(pid), 10), target) {
			return true
		}
	}
	// Fast path 2: when excludeProcesses is empty, no other process can match.
	if len(names) == 0 {
		return false
	}

	// Fast path 3: enumerate /proc via Readdirnames (no stat/sort overhead) and
	// resolve unseen PIDs immediately while reusing a short-TTL name cache for
	// unchanged PIDs so non-excluded host processes incur zero /exe or /comm syscalls.
	procDir, err := os.Open("/proc")
	if err != nil {
		return false
	}
	entries, err := procDir.Readdirnames(-1)
	procDir.Close()
	if err != nil {
		return false
	}
	now := time.Now().UnixNano()
	for _, pidStr := range entries {
		if len(pidStr) == 0 || pidStr[0] < '0' || pidStr[0] > '9' {
			continue
		}
		pid64, err := strconv.ParseUint(pidStr, 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		if _, isSelf := selfPids[pid]; isSelf {
			continue
		}
		name := pidNames.lookup(pid, pidStr, now)
		if name == "" {
			continue
		}
		if _, listed := names[name]; !listed {
			continue
		}
		if pidHoldsSocketTarget(pidStr, target) {
			return true
		}
	}
	return false
}

func pidHoldsSocketTarget(pidStr, target string) bool {
	fdDir := "/proc/" + pidStr + "/fd"
	dir, err := os.Open(fdDir)
	if err != nil {
		return false
	}
	fds, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return false
	}
	prefix := fdDir + "/"
	for _, fd := range fds {
		if link, err := os.Readlink(prefix + fd); err == nil && link == target {
			return true
		}
	}
	return false
}

func socketInode(proto string, src netip.AddrPort) (uint32, error) {
	if proto != "tcp" && proto != "udp" {
		return 0, fmt.Errorf("unknown protocol %q", proto)
	}
	want := src.Addr().Unmap()
	if want.Is6() {
		inode, err := socketInodeFamily(proto, unix.AF_INET6, want, src.Port())
		if err == nil {
			return inode, nil
		}
		return procNetSocketInode(proto, true, want, src.Port())
	}

	inode, err := socketInodeFamily(proto, unix.AF_INET, want, src.Port())
	if err == nil {
		if inode != 0 {
			return inode, nil
		}
		// A dual-stack AF_INET6 socket holding an IPv4 flow resides in the v6 table.
		if v6Inode, v6Err := socketInodeFamily(proto, unix.AF_INET6, want, src.Port()); v6Err == nil {
			return v6Inode, nil
		}
		return 0, nil
	}

	// Fallback when kernel sock_diag module is not loaded (e.g. minimal VMs, containers, OpenWrt).
	inode, procErr := procNetSocketInode(proto, false, want, src.Port())
	if procErr != nil {
		return 0, fmt.Errorf("sock_diag: %w", err)
	}
	if inode != 0 {
		return inode, nil
	}
	v6Inode, _ := procNetSocketInode(proto, true, want, src.Port())
	return v6Inode, nil
}

func socketInodeFamily(proto string, family uint8, want netip.Addr, port uint16) (uint32, error) {
	var (
		sockets []*netlink.Socket
		err     error
	)
	switch proto {
	case "tcp":
		sockets, err = netlink.SocketDiagTCP(family)
	case "udp":
		sockets, err = netlink.SocketDiagUDP(family)
	}
	if err != nil {
		return 0, err
	}
	var wildcard uint32
	for _, s := range sockets {
		if s.ID.SourcePort != port {
			continue
		}
		local, ok := netip.AddrFromSlice(s.ID.Source)
		if !ok {
			continue
		}
		local = local.Unmap()
		if local == want && s.INode != 0 {
			return s.INode, nil
		}
		if local.IsUnspecified() && wildcard == 0 && s.INode != 0 {
			wildcard = s.INode
		}
	}
	return wildcard, nil
}

func procNetSocketInode(proto string, v6 bool, want netip.Addr, port uint16) (uint32, error) {
	path := "/proc/net/" + proto
	if v6 {
		path += "6"
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	var wildcard uint32
	// Pre-filter lines by ":XXXX " hex port before allocating strings.Fields.
	const hexDigits = "0123456789ABCDEF"
	portNeedle := [6]byte{
		':',
		hexDigits[(port>>12)&0xf],
		hexDigits[(port>>8)&0xf],
		hexDigits[(port>>4)&0xf],
		hexDigits[port&0xf],
		' ',
	}

	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		line := scanner.Bytes()
		if !bytes.Contains(line, portNeedle[:]) {
			continue
		}
		fields := strings.Fields(string(line))
		if len(fields) < 10 {
			continue
		}
		localAddr, localPort, ok := parseProcNetAddrPort(fields[1], v6)
		if !ok || localPort != port {
			continue
		}
		inode64, err := strconv.ParseUint(fields[9], 10, 32)
		if err != nil || inode64 == 0 {
			continue
		}
		localAddr = localAddr.Unmap()
		if localAddr == want {
			return uint32(inode64), nil
		}
		if localAddr.IsUnspecified() && wildcard == 0 {
			wildcard = uint32(inode64)
		}
	}
	return wildcard, scanner.Err()
}

func parseProcNetAddrPort(s string, v6 bool) (netip.Addr, uint16, bool) {
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return netip.Addr{}, 0, false
	}
	port64, err := strconv.ParseUint(s[colon+1:], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	hexIP := s[:colon]
	if !v6 {
		if len(hexIP) != 8 {
			return netip.Addr{}, 0, false
		}
		u, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(u))
		return netip.AddrFrom4(b), uint16(port64), true
	}
	if len(hexIP) != 32 {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		u, err := strconv.ParseUint(hexIP[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(u))
	}
	return netip.AddrFrom16(b), uint16(port64), true
}

// ownersOfInode scans /proc/<pid>/fd for "socket:[inode]".
func ownersOfInode(inode uint32) ([]owner, error) {
	target := "socket:[" + strconv.FormatUint(uint64(inode), 10) + "]"
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var owners []owner
	var lastErr error
	for _, p := range procs {
		pidStr := p.Name()
		if len(pidStr) == 0 || pidStr[0] < '0' || pidStr[0] > '9' {
			continue
		}
		pid, err := strconv.ParseUint(pidStr, 10, 32)
		if err != nil {
			continue
		}
		fdDir := "/proc/" + pidStr + "/fd"
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if os.IsPermission(err) {
				lastErr = err
			}
			continue
		}
		prefix := fdDir + "/"
		for _, fd := range fds {
			link, err := os.Readlink(prefix + fd.Name())
			if err != nil || link != target {
				continue
			}
			owners = append(owners, owner{pid: uint32(pid), name: processName(uint32(pid))})
			break
		}
	}
	if len(owners) == 0 && lastErr != nil {
		return nil, fmt.Errorf("scanning /proc: %w", lastErr)
	}
	return owners, nil
}

// processName prefers the executable's basename; comm is only 15 bytes.
func processName(pid uint32) string {
	return processNameFast(strconv.FormatUint(uint64(pid), 10))
}

func processNameFast(pidStr string) string {
	exe, err := os.Readlink("/proc/" + pidStr + "/exe")
	if err == nil {
		return filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	}
	// Kernel threads and zombies return ENOENT/ESRCH on /exe and cannot own user sockets;
	// only fall back to /comm when /exe is unreadable due to permissions.
	if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) {
		return ""
	}
	if comm, err := os.ReadFile("/proc/" + pidStr + "/comm"); err == nil {
		return strings.TrimSpace(string(comm))
	}
	return ""
}
