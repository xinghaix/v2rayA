// SPDX-License-Identifier: MPL-2.0
package tunmips

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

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

// platformExcluded checks whether the socket behind (proto, src) belongs to any
// PID in selfPids or any executable basename in names without scanning all
// /proc/<pid>/fd/* symlinks across unrelated processes.
func platformExcluded(proto string, src netip.AddrPort, selfPids map[uint32]struct{}, names map[string]struct{}) bool {
	inode, err := socketInode(proto, src)
	if err != nil {
		errors.LogDebug(context.Background(), "tun-mips: owner of ", proto, " ", src, " unknown: ", err)
		return false
	}
	if inode == 0 {
		errors.LogDebug(context.Background(), "tun-mips: owner of ", proto, " ", src, " unknown: no socket")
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

	// Fast path 3: filter processes by /proc/<pid>/exe (1 readlink/process)
	// before opening /proc/<pid>/fd (hundreds of FDs/process).
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, p := range procs {
		pidStr := p.Name()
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
		name := normalizeName(processName(pid))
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
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return false
	}
	prefix := fdDir + "/"
	for _, fd := range fds {
		if link, err := os.Readlink(prefix + fd.Name()); err == nil && link == target {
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
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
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
	pidStr := strconv.FormatUint(uint64(pid), 10)
	if exe, err := os.Readlink("/proc/" + pidStr + "/exe"); err == nil {
		return filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	}
	if comm, err := os.ReadFile("/proc/" + pidStr + "/comm"); err == nil {
		return strings.TrimSpace(string(comm))
	}
	return ""
}
