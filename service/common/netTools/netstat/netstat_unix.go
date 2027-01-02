// +build linux plan9 freebsd solaris

package netstat

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)


const (
	pathNet  = "/proc/net"
	pathProc = "/proc"

	ipv4StrLen = 8
	ipv6StrLen = 32
)

func parseIPv4(s string) (net.IP, error) {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return nil, fmt.Errorf("parseIPv4: %w", err)
	}
	ip := make(net.IP, net.IPv4len)
	binary.LittleEndian.PutUint32(ip, uint32(v))
	return ip, nil
}

func parseIPv6(s string) (net.IP, error) {
	ip := make(net.IP, net.IPv6len)
	const grpLen = 4
	i, j := 0, 4
	for len(s) != 0 {
		grp := s[0:8]
		u, err := strconv.ParseUint(grp, 16, 32)
		binary.LittleEndian.PutUint32(ip[i:j], uint32(u))
		if err != nil {
			return nil, fmt.Errorf("parseIPv6: %w", err)
		}
		i, j = i+grpLen, j+grpLen
		s = s[8:]
	}
	return ip, nil
}

func parseAddr(s string) (*Address, error) {
	fields := strings.Split(s, ":")
	if len(fields) < 2 {
		return nil, fmt.Errorf("netstat: not enough fields: %v", s)
	}
	var ip net.IP
	var err error
	switch len(fields[0]) {
	case ipv4StrLen:
		ip, err = parseIPv4(fields[0])
	case ipv6StrLen:
		ip, err = parseIPv6(fields[0])
	default:
		return nil, fmt.Errorf("parseAddr: Bad formatted string")
	}
	if err != nil {
		return nil, fmt.Errorf("parseAddr: %w", err)
	}
	v, err := strconv.ParseUint(fields[1], 16, 16)
	if err != nil {
		return nil, fmt.Errorf("parseAddr: %w", err)
	}
	return &Address{IP: ip, Port: int(v)}, nil
}

var (
	SocketFreedErr    = fmt.Errorf("process not found, correspond socket was freed")
	ProcOpenFailedErr = fmt.Errorf("cannot open the directory /proc")
)

func FillProcesses(sockets []*Socket) error {
	if len(sockets) == 0 {
		return nil
	}
	mapInodeSocket := make(map[string]*Socket, len(sockets))
	iNodes := make(map[string]struct{}, len(sockets))
	for i, s := range sockets {
		s.processMutex.Lock()
		defer s.processMutex.Unlock()
		if s.Proc != nil {
			continue
		}
		mapInodeSocket[s.inode] = sockets[i]
		iNodes[s.inode] = struct{}{}
	}
	if len(iNodes) == 0 {
		return nil
	}
	f, err := os.ReadDir(pathProc)
	if err != nil {
		return ProcOpenFailedErr
	}
loop1:
	for _, fi := range f {
		if len(iNodes) == 0 {
			break
		}
		fn := fi.Name()
		if !fi.IsDir() {
			continue
		}
		for _, t := range fn {
			if t > '9' || t < '0' {
				continue loop1
			}
		}
		if matched := matchProcessSockets(fn, iNodes); len(matched) > 0 {
			pn, ppid := getProcessInfo(fn)
			proc := &Process{
				PID:  fn,
				PPID: ppid,
				Name: pn,
			}
			for _, inode := range matched {
				mapInodeSocket[inode].Proc = proc
				delete(iNodes, inode)
			}
		}
	}
	return nil
}

/*
较为消耗资源
*/
func (s *Socket) Process() (*Process, error) {
	s.processMutex.Lock()
	s.processMutex.Unlock()
	if s.Proc != nil {
		return s.Proc, nil
	}
	f, err := os.ReadDir(pathProc)
	if err != nil {
		return nil, nil
	}
	targetInodes := map[string]struct{}{s.inode: {}}
loop1:
	for _, fi := range f {
		fn := fi.Name()
		if !fi.IsDir() {
			continue
		}
		for _, t := range fn {
			if t > '9' || t < '0' {
				continue loop1
			}
		}
		if isProcessSocket(fn, targetInodes) != "" {
			pn, ppid := getProcessInfo(fn)
			s.Proc = &Process{
				PID:  fn,
				PPID: ppid,
				Name: pn,
			}
			return s.Proc, nil
		}
	}
	return nil, SocketFreedErr
}

/*
没有做缓存，每次调用都会扫描，消耗资源
*/

var ErrorNotFound = fmt.Errorf("process not found")

func findProcessID(pname string) (pids []string, err error) {
	f, err := os.ReadDir(pathProc)
	if err != nil {
		err = fmt.Errorf("findProcessID: %w", err)
		return
	}
loop1:
	for _, fi := range f {
		if !fi.IsDir() {
			continue
		}
		fn := fi.Name()
		for _, t := range fn {
			if t > '9' || t < '0' {
				continue loop1
			}
		}
		if pn, _ := getProcessInfo(fn); pn == pname {
			pids = append(pids, fn)
		}
	}
	if len(pids) > 0 {
		return pids, nil
	}
	return nil, ErrorNotFound
}

func getProcName(s string) string {
	_, after, ok := strings.Cut(s, "(")
	if !ok {
		return ""
	}
	name, _, ok := strings.CutLast(after, ")")
	if !ok {
		return ""
	}
	return name
}

func getProcessInfo(pid string) (pn string, ppid string) {
	p := filepath.Join(pathProc, pid, "stat")
	b, err := os.ReadFile(p)
	if err != nil {
		err = fmt.Errorf("getProcessInfo: %w", err)
		return
	}
	sp := bytes.Fields(b)
	if len(sp) < 4 {
		return "", ""
	}
	pn = string(sp[1])
	return getProcName(pn), string(sp[3])
}

func parseSocketInodeLink(lk string) (string, bool) {
	if !strings.HasPrefix(lk, "socket:[") || !strings.HasSuffix(lk, "]") {
		return "", false
	}
	return lk[len("socket:[") : len(lk)-1], true
}

func matchProcessSockets(pid string, socketInode map[string]struct{}) []string {
	// link name is of the form socket:[5860846]
	p := filepath.Join(pathProc, pid, "fd")
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	fns, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return nil
	}
	var matched []string
	for _, fn := range fns {
		lk, err := os.Readlink(filepath.Join(p, fn))
		if err != nil {
			continue
		}
		inode, ok := parseSocketInodeLink(lk)
		if !ok {
			continue
		}
		if _, want := socketInode[inode]; want {
			matched = append(matched, inode)
			if len(matched) == len(socketInode) {
				break
			}
		}
	}
	return matched
}

func isProcessSocket(pid string, socketInode map[string]struct{}) string {
	// link name is of the form socket:[5860846]
	p := filepath.Join(pathProc, pid, "fd")
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	fns, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return ""
	}
	for _, fn := range fns {
		lk, err := os.Readlink(filepath.Join(p, fn))
		if err != nil {
			continue
		}
		if inode, ok := parseSocketInodeLink(lk); ok {
			if _, want := socketInode[inode]; want {
				return inode
			}
		}
	}
	return ""
}

func getProcessSocketSet(pid string) (set []string) {
	// link name is of the form socket:[5860846]
	p := filepath.Join(pathProc, pid, "fd")
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	fns, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		err = fmt.Errorf("getProcessSocketSet: %w", err)
		return
	}
	for _, fn := range fns {
		lk, err := os.Readlink(filepath.Join(p, fn))
		if err != nil {
			continue
		}
		if strings.HasPrefix(lk, "socket:[") {
			set = append(set, lk[8:len(lk)-1])
		}
	}
	return
}

func parseSocktab(r io.Reader) (map[int][]*Socket, error) {
	br := bufio.NewScanner(r)
	tab := make(map[int][]*Socket)

	// Discard title
	br.Scan()

	for br.Scan() {
		var s Socket
		line := br.Text()
		// Skip comments
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 12 {
			return tab, fmt.Errorf("netstat: not enough fields: %v, %v", len(fields), fields)
		}
		addr, err := parseAddr(fields[1])
		if err != nil {
			return tab, err
		}
		s.LocalAddress = addr
		addr, err = parseAddr(fields[2])
		if err != nil {
			return tab, err
		}
		s.RemoteAddress = addr
		u, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil {
			err = fmt.Errorf("parseSocktab: %w", err)
			return tab, err
		}
		s.State = SkState(u)
		s.UID = fields[7]
		s.inode = fields[9]
		tab[s.LocalAddress.Port] = append(tab[s.LocalAddress.Port], &s)
	}
	if br.Err() != nil {
		return nil, fmt.Errorf("parseSocktab: %w", br.Err())
	}
	return tab, nil
}
func ToPortMap(protocols []string) (map[string]map[int][]*Socket, error) {
	m := make(map[string]map[int][]*Socket)
	for _, proto := range protocols {
		switch proto {
		case "tcp", "tcp6", "udp", "udp6":
			f, err := os.Open(filepath.Join(pathNet, proto))
			if err != nil {
				continue
			}
			m[proto], err = parseSocktab(f)
			if err != nil {
				f.Close()
				return nil, err
			}
			f.Close()
		default:
		}
	}

	return m, nil
}

func IsProcessListenPort(pname string, port int) (is bool, err error) {
	protocols := []string{"tcp", "tcp6"}
	m, err := ToPortMap(protocols)
	if err != nil {
		return
	}
	iNodes := make(map[string]struct{})
	for _, proto := range protocols {
		for _, v := range m[proto][port] {
			if v.State == Listen || v.State == Established {
				iNodes[v.inode] = struct{}{}
			}
		}
	}
	if len(iNodes) == 0 {
		return false, nil
	}
	pids, err := findProcessID(pname)
	if err != nil {
		if errors.Is(err, ErrorNotFound) {
			return false, nil
		}
		return
	}
	for _, pid := range pids {
		if isProcessSocket(pid, iNodes) != "" {
			return true, nil
		}
	}
	return false, nil
}

func Print(protocols []string) string {
	var buffer strings.Builder
	protos := make([]string, 0, 4)
	for _, proto := range protocols {
		switch proto {
		case "tcp", "tcp6", "udp", "udp6":
			protos = append(protos, proto)
		}
	}
	m, err := ToPortMap(protos)
	if err != nil {
		return ""
	}
	buffer.WriteString(fmt.Sprintf("%-6v%-25v%-25v%-15v%-6v%-9v%v\n", "Proto", "Local Address", "Foreign Address", "State", "User", "Inode", "PID/Program name"))
	var sockets []*Socket
	for _, proto := range protos {
		for _, v := range m[proto] {
			sockets = append(sockets, v...)
		}
	}
	_ = FillProcesses(sockets)
	for _, proto := range protos {
		for _, sockets := range m[proto] {
			for _, v := range sockets {
				process, err := v.Process()
				var pstr string
				if err != nil {
					pstr = ""
				} else {
					pstr = process.PID + "/" + process.Name
				}
				buffer.WriteString(fmt.Sprintf(
					"%-6v%-25v%-25v%-15v%-6v%-9v%v\n",
					proto,
					v.LocalAddress.IP.String()+"/"+strconv.Itoa(v.LocalAddress.Port),
					v.RemoteAddress.IP.String()+"/"+strconv.Itoa(v.RemoteAddress.Port),
					v.State.String(),
					v.UID,
					v.inode,
					pstr,
				))
			}
		}
	}
	return buffer.String()
}
