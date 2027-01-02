package v2ray

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shirou/gopsutil/v3/mem"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/serverObj"
	"github.com/v2rayA/v2rayA/kernel/v2ray/asset"
	"github.com/v2rayA/v2rayA/kernel/v2ray/where"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

var NoConnectedServerErr = common.Coded("NO_SERVER_SELECTED", fmt.Errorf("no selected servers"), nil)

// Process is a v2ray-core process
type Process struct {
	// mutex protect the proc
	mutex           sync.Mutex
	proc            *os.Process
	procCancel      func() // cancel func for proc
	template        *Template
	tag2WhichIndex  map[string]int
	outboundTag2Ref map[string]map[string]configure.NodeRef
	tag2Ref         map[string]configure.NodeRef
	isolatedMu      sync.RWMutex
	isolatedByLink  map[string]string
	selectedMu      sync.RWMutex
	selectedTags    map[string]string
	done            chan struct{}
	expectedStop    atomic.Bool
}

func (p *Process) setSelectedTag(outbound, tag string) bool {
	if p == nil || outbound == "" {
		return false
	}
	p.selectedMu.Lock()
	defer p.selectedMu.Unlock()
	if p.selectedTags == nil {
		p.selectedTags = make(map[string]string)
	}
	if prev := p.selectedTags[outbound]; prev == tag {
		return false
	}
	if tag == "" {
		delete(p.selectedTags, outbound)
	} else {
		p.selectedTags[outbound] = tag
	}
	return true
}

// SelectedTag returns the last live selected outbound tag reported by the core
// for the given balancer group, or empty when unknown or stopped.
func (p *Process) SelectedTag(outbound string) string {
	if p == nil || outbound == "" {
		return ""
	}
	p.selectedMu.RLock()
	defer p.selectedMu.RUnlock()
	return p.selectedTags[outbound]
}

func (p *Process) recordIsolated(link, reason string) {
	if p == nil || link == "" || reason == "" {
		return
	}
	p.isolatedMu.Lock()
	if p.isolatedByLink == nil {
		p.isolatedByLink = make(map[string]string)
	}
	p.isolatedByLink[link] = reason
	p.isolatedMu.Unlock()
}

// IsolatedByLink returns a snapshot of node URL -> isolation reason for
// nodes excluded during template generation or v2raya_core config load.
func (p *Process) IsolatedByLink() map[string]string {
	if p == nil {
		return nil
	}
	p.isolatedMu.RLock()
	defer p.isolatedMu.RUnlock()
	if len(p.isolatedByLink) == 0 {
		return nil
	}
	out := make(map[string]string, len(p.isolatedByLink))
	for k, v := range p.isolatedByLink {
		out[k] = v
	}
	return out
}

// HasAutoPinCandidates reports whether the running process template contains
// any connected node eligible for automatic TOFU certificate pinning.
func (p *Process) HasAutoPinCandidates() bool {
	return p != nil && p.template.HasAutoPinCandidates()
}

func NewProcess(tmpl *Template,
	prestart func() error, poststart func() error,
	postUnexpectedStop func(p *Process),
) (ret *Process, err error) {
	process := &Process{
		template: tmpl,
		done:     make(chan struct{}),
	}
	if len(tmpl.IsolatedByLink) > 0 {
		process.isolatedByLink = make(map[string]string, len(tmpl.IsolatedByLink))
		for k, v := range tmpl.IsolatedByLink {
			process.isolatedByLink[k] = v
		}
	}
	var rollbackStage int
	defer func() {
		if err != nil {
			process.rollback(rollbackStage)
		}
	}()
	// The template's API producers were started with it; a start that
	// fails before the process owns them must stop them, or each failed
	// start leaves a goroutine polling a port nothing listens on.
	defer func() {
		if err != nil {
			_ = tmpl.Close()
		}
	}()

	// DNS 模块由 v2raya-core 进程内启动（基于 dns_module 配置段），
	// v2rayA 仅负责生成配置和在透明代理时应用防火墙规则。
	if tmpl.Setting != nil && tmpl.DnsModuleConfig != nil {
		log.Info("DNS module config written to v2raya-core config")
	}
	if tmpl.MultiObservatory != nil {
		process.initObservedRefs(tmpl)
	}
	err = WriteV2rayConfig(tmpl.ToConfigBytes())
	if err != nil {
		return nil, err
	}
	if err = tmpl.CheckInboundPortsOccupied(); err != nil {
		return nil, err
	}
	pCtx, cancel := context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			cancel()
		}
	}()
	if tmpl.API == nil {
		log.Fatal("unexpected tmpl.API == nil")
	}
	process.procCancel = cancel
	if err = prestart(); err != nil {
		return nil, err
	}
	writer := newCoreLogWriter(logWriter, func(line string) {
		if tag, reason, ok := parseCoreIsolationLine(line); ok {
			if link := tmpl.Tag2Link[tag]; link != "" {
				process.recordIsolated(link, reason)
			}
		}
	})
	proc, err := startCoreProcessWithWriterAndMemoryMode(pCtx, writer, configure.ResolveMemoryMode(tmpl.Setting))
	if err != nil {
		var coded *common.CodedError
		if errors.As(err, &coded) {
			return nil, err
		}
		return nil, common.Coded("CORE_START_FAILED", err, map[string]interface{}{"detail": err.Error()})
	}
	rollbackStage = 1 // xray 已启动
	if err = poststart(); err != nil {
		return nil, err
	}
	process.proc = proc
	var unexpectedExiting atomic.Bool
	go func() {
		defer close(process.done)
		p, e := proc.Wait()
		if process.expectedStop.Load() {
			// canceled by v2rayA
			return
		}
		defer postUnexpectedStop(process)
		var t []string
		if p != nil {
			if p.Success() {
				return
			}
			t = append(t, p.String())
		}
		if e != nil {
			t = append(t, e.Error())
		}
		log.Warn("v2ray-core: %v", strings.Join(t, ": "))
		unexpectedExiting.Store(true)
	}()
	// ports to check
	portList := []string{strconv.Itoa(tmpl.ApiPort)}
	log.Trace("portList for connectivity test: %+v", portList)
	startTime := time.Now()
	startTimeOut := time.Duration(conf.GetEnvironmentConfig().CoreStartupTimeout) * time.Second
	pollSleep := 5 * time.Millisecond
	for i := 0; i < len(portList); {
		conn, dialErr := net.Dial("tcp", net.JoinHostPort("127.0.0.1", portList[i]))
		if dialErr == nil {
			conn.Close()
			i++
			pollSleep = 5 * time.Millisecond
			continue
		}
		if unexpectedExiting.Load() {
			return nil, common.Coded("CORE_START_FAILED", fmt.Errorf("v2raya_core exited right after starting; the reason is in the v2rayA log"), map[string]interface{}{"detail": "v2raya_core exited right after starting; the reason is in the v2rayA log"})
		}
		if time.Since(startTime) > startTimeOut {
			log.Info("Attempting to terminate timed-out process with SIGTERM")
			process.expectedStop.Store(true)
			_ = proc.Signal(syscall.SIGTERM)
			timeoutErr := fmt.Errorf("v2raya_core did not open its API port within %d s (--core-startup-timeout); the reason is in the v2rayA log", int(startTimeOut/time.Second))
			return nil, common.Coded("CORE_START_FAILED", timeoutErr, map[string]interface{}{"detail": timeoutErr.Error()})
		}
		time.Sleep(pollSleep)
		if pollSleep < 100*time.Millisecond {
			pollSleep = min(pollSleep*2, 100*time.Millisecond)
		}
	}
	log.Trace("Cost of waiting for v2ray-core: %v", time.Since(startTime).String())
	tmpl.TrimAfterSerialize()
	return process, nil
}

type logInfoWriter struct {
}

type coreLogSeverity int

const (
	coreLogInfo coreLogSeverity = iota
	coreLogWarn
	coreLogError
)

var (
	prefixErrBracket   = []byte("[Error] ")
	prefixFailedTo     = []byte("Failed to ")
	prefixPanic        = []byte("panic:")
	prefixDnsErr       = []byte("[dns] error:")
	prefixDnsErrWrite  = []byte("[dns] error writing response")
	prefixDnsLoop      = []byte("[dns] loop detected:")
	prefixDnsPrefetch  = []byte("[dns] prefetch error")
	prefixDnsModWarn   = []byte("[dns module] warning:")
	bytesSkippedOut    = []byte(coreSkippedOutboundPrefix)
	bytesIsolatedOut   = []byte(coreIsolatedOutboundPrefix)
)

// classifyCoreLogLevel maps v2raya_core stdout/stderr lines to v2rayA log
// levels so real core errors, DNS query/loop failures, and outbound isolation
// warnings remain visible at the default "warn" level without flooding it with
// startup banners, deprecation notices, or periodic observatory burst pings.
func classifyCoreLogLevel(msg string) coreLogSeverity {
	switch {
	case strings.HasPrefix(msg, "[Error] "),
		strings.HasPrefix(msg, "Failed to "),
		strings.HasPrefix(msg, "panic:"):
		return coreLogError
	case strings.HasPrefix(msg, "[dns] error:"),
		strings.HasPrefix(msg, "[dns] error writing response"),
		strings.HasPrefix(msg, "[dns] loop detected:"),
		strings.HasPrefix(msg, "[dns] prefetch error"),
		strings.HasPrefix(msg, "[dns module] warning:"),
		strings.Contains(msg, coreSkippedOutboundPrefix),
		strings.Contains(msg, coreIsolatedOutboundPrefix):
		return coreLogWarn
	default:
		return coreLogInfo
	}
}

func classifyCoreLogLevelBytes(msg []byte) coreLogSeverity {
	switch {
	case hasBytesPrefix(msg, prefixErrBracket),
		hasBytesPrefix(msg, prefixFailedTo),
		hasBytesPrefix(msg, prefixPanic):
		return coreLogError
	case hasBytesPrefix(msg, prefixDnsErr),
		hasBytesPrefix(msg, prefixDnsErrWrite),
		hasBytesPrefix(msg, prefixDnsLoop),
		hasBytesPrefix(msg, prefixDnsPrefetch),
		hasBytesPrefix(msg, prefixDnsModWarn),
		containsBytes(msg, bytesSkippedOut),
		containsBytes(msg, bytesIsolatedOut):
		return coreLogWarn
	default:
		return coreLogInfo
	}
}

func hasBytesPrefix(b, prefix []byte) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := range prefix {
		if b[i] != prefix[i] {
			return false
		}
	}
	return true
}

func containsBytes(b, sub []byte) bool {
	if len(sub) == 0 || len(b) < len(sub) {
		return false
	}
	first := sub[0]
	limit := len(b) - len(sub)
	for i := 0; i <= limit; i++ {
		if b[i] != first {
			continue
		}
		match := true
		for j := 1; j < len(sub); j++ {
			if b[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

// stripCoreLogTimestamp removes a leading "YYYY/MM/DD HH:MM:SS " prefix in O(1)
// without allocating or calling time.Parse.
func stripCoreLogTimestamp(line []byte) []byte {
	if len(line) < 20 {
		return line
	}
	if isASCIIDigit(line[0]) && isASCIIDigit(line[1]) && isASCIIDigit(line[2]) && isASCIIDigit(line[3]) &&
		line[4] == '/' &&
		isASCIIDigit(line[5]) && isASCIIDigit(line[6]) &&
		line[7] == '/' &&
		isASCIIDigit(line[8]) && isASCIIDigit(line[9]) &&
		line[10] == ' ' &&
		isASCIIDigit(line[11]) && isASCIIDigit(line[12]) &&
		line[13] == ':' &&
		isASCIIDigit(line[14]) && isASCIIDigit(line[15]) &&
		line[16] == ':' &&
		isASCIIDigit(line[17]) && isASCIIDigit(line[18]) &&
		line[19] == ' ' {
		// Validate basic calendar/clock bounds to match time.Parse semantics.
		month := (line[5]-'0')*10 + (line[6] - '0')
		day := (line[8]-'0')*10 + (line[9] - '0')
		hour := (line[11]-'0')*10 + (line[12] - '0')
		min := (line[14]-'0')*10 + (line[15] - '0')
		sec := (line[17]-'0')*10 + (line[18] - '0')
		if month >= 1 && month <= 12 && day >= 1 && day <= 31 && hour <= 23 && min <= 59 && sec <= 59 {
			return line[20:]
		}
	}
	return line
}

func (w logInfoWriter) Write(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	data := p
	if data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	infoOn := log.InfoEnabled()
	for {
		idx := -1
		for i, c := range data {
			if c == '\n' {
				idx = i
				break
			}
		}
		var line []byte
		if idx < 0 {
			line = data
		} else {
			line = data[:idx]
		}
		msg := stripCoreLogTimestamp(line)
		switch classifyCoreLogLevelBytes(msg) {
		case coreLogError:
			log.Error("%v", string(msg))
		case coreLogWarn:
			log.Warn("%v", string(msg))
		default:
			if infoOn {
				log.Info("%v", string(msg))
			}
		}
		if idx < 0 {
			break
		}
		data = data[idx+1:]
	}
	return len(p), nil
}

var logWriter logInfoWriter

const (
	coreSkippedOutboundPrefix  = "v2raya-core: skipped invalid outbound with tag "
	coreIsolatedOutboundPrefix = "v2raya-core: isolated invalid outbound with tag "
	coreIsolatedOutboundMid    = " via blackhole: "
	maxCoreLogLineBuf          = 64 * 1024
)

func parseCoreIsolationLine(line string) (tag, reason string, ok bool) {
	line = strings.TrimSpace(line)
	if idx := strings.Index(line, coreSkippedOutboundPrefix); idx >= 0 {
		rest := line[idx+len(coreSkippedOutboundPrefix):]
		tagPart, reasonPart, found := strings.Cut(rest, ": ")
		if found && strings.TrimSpace(tagPart) != "" {
			return strings.TrimSpace(tagPart), strings.TrimSpace(reasonPart), true
		}
	}
	if idx := strings.Index(line, coreIsolatedOutboundPrefix); idx >= 0 {
		rest := line[idx+len(coreIsolatedOutboundPrefix):]
		tagPart, reasonPart, found := strings.Cut(rest, coreIsolatedOutboundMid)
		if found && strings.TrimSpace(tagPart) != "" {
			return strings.TrimSpace(tagPart), strings.TrimSpace(reasonPart), true
		}
	}
	return "", "", false
}

type coreLogWriter struct {
	mu     sync.Mutex
	dst    io.Writer
	onLine func(string)
	buf    []byte
}

func newCoreLogWriter(dst io.Writer, onLine func(string)) *coreLogWriter {
	return &coreLogWriter{dst: dst, onLine: onLine}
}

func (w *coreLogWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if w.onLine == nil || len(p) == 0 {
		return n, err
	}
	w.mu.Lock()
	w.buf = append(w.buf, p...)
	var lines []string
	start := 0
	for i := 0; i < len(w.buf); i++ {
		if w.buf[i] == '\n' {
			lines = append(lines, string(w.buf[start:i]))
			start = i + 1
		}
	}
	if start > 0 {
		rem := len(w.buf) - start
		if rem == 0 {
			w.buf = nil
		} else {
			copy(w.buf[:rem], w.buf[start:])
			w.buf = w.buf[:rem]
		}
	} else if len(w.buf) > maxCoreLogLineBuf {
		w.buf = nil
	}
	w.mu.Unlock()
	for _, line := range lines {
		w.onLine(line)
	}
	return n, err
}

func (p *Process) Close() error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	// 停止 xray 进程（v2raya-core 内部会同时关闭 DNS 模块）
	if p.procCancel != nil {
		cancel := p.procCancel
		p.expectedStop.Store(true)
		p.procCancel = nil
		cancel()
		err := p.template.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *Process) WaitUntilExit(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		<-p.done
		return nil
	}
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func RunWithLog(ctx context.Context, name string, argv []string, dir string, env []string) (*os.Process, error) {
	return RunWithLogWriter(ctx, name, argv, dir, env, logWriter)
}

func RunWithLogWriter(ctx context.Context, name string, argv []string, dir string, env []string, w io.Writer) (*os.Process, error) {
	if w == nil {
		w = logWriter
	}
	cmd := exec.CommandContext(ctx, name)
	setCoreParentDeathSignal(cmd)
	cmd.Args = argv
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdout = w
	cmd.Stderr = w
	err := cmd.Start()
	if err != nil {
		return nil, err
	}
	return cmd.Process, nil
}

func StartCoreProcess(ctx context.Context) (*os.Process, error) {
	return StartCoreProcessWithWriter(ctx, logWriter)
}

func buildCoreEnv(baseEnv []string, assetDir string, memMode configure.MemoryMode, availMemMiB uint64, hasMemInfo bool) []string {
	gcPercent, overrideGC := configure.MemoryModeGCPercent(memMode)
	env := make([]string, 0, len(baseEnv)+5)
	for _, e := range baseEnv {
		// Skip existing V2RAY_LOCATION_ASSET, XRAY_LOCATION_ASSET, V2RAY_CONF_GEOLOADER,
		// and strip inherited GOGC only when an explicit non-default memoryMode overrides it.
		if strings.HasPrefix(e, "V2RAY_LOCATION_ASSET=") ||
			strings.HasPrefix(e, "XRAY_LOCATION_ASSET=") ||
			strings.HasPrefix(e, "V2RAY_CONF_GEOLOADER=") ||
			(overrideGC && strings.HasPrefix(e, "GOGC=")) {
			continue
		}
		env = append(env, e)
	}

	// Add asset directory to environment based on core type.
	// v2raya_core is based on xray-core and uses XRAY_LOCATION_ASSET.
	env = append(env, "XRAY_LOCATION_ASSET="+assetDir)

	if overrideGC {
		env = append(env, fmt.Sprintf("GOGC=%d", gcPercent))
	}
	if hasMemInfo && availMemMiB < 2048 {
		env = append(env, "V2RAY_CONF_GEOLOADER=memconservative")
	}
	return env
}

func StartCoreProcessWithWriter(ctx context.Context, w io.Writer) (*os.Process, error) {
	return startCoreProcessWithWriterAndMemoryMode(ctx, w, configure.ResolveMemoryMode(configure.GetSettingNotNil()))
}

func startCoreProcessWithWriterAndMemoryMode(ctx context.Context, w io.Writer, memMode configure.MemoryMode) (*os.Process, error) {
	v2rayBinPath, err := where.GetV2rayBinPath()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(v2rayBinPath)
	var arguments = []string{
		v2rayBinPath,
		"run",
		"--config=" + asset.GetV2rayConfigPath(),
	}
	if confdir := asset.GetV2rayConfigDirPath(); confdir != "" {
		arguments = append(arguments, "--confdir="+confdir)
	}

	// Get asset directory
	assetDir := asset.GetV2rayLocationAssetOverride()
	// The core is told to look in assetDir and nowhere else, so put the dat
	// files there first when they live in a system directory.
	asset.EnsureCoreAssets(assetDir)
	log.Info("Asset directory for %s: %v", "v2raya_core", assetDir)

	var availMemMiB uint64
	hasMemInfo := false
	memstat, err := mem.VirtualMemory()
	if err != nil {
		log.Warn("cannot get memory info: %v", err)
	} else {
		availMemMiB = memstat.Available / 1024 / 1024
		hasMemInfo = true
		if availMemMiB < 2048 {
			log.Info("low memory: %vMiB, set V2RAY_CONF_GEOLOADER=memconservative", availMemMiB)
		}
	}
	if gcPercent, overrideGC := configure.MemoryModeGCPercent(memMode); overrideGC {
		log.Info("Applying memoryMode=%s (GOGC=%d) to v2raya_core", memMode, gcPercent)
	}
	env := buildCoreEnv(os.Environ(), assetDir, memMode, availMemMiB, hasMemInfo)

	log.Debug(strings.Join(arguments, " "))
	proc, err := RunWithLogWriter(ctx, v2rayBinPath, arguments, dir, env, w)
	if err != nil {
		return nil, err
	}
	return proc, nil
}

func findAvailablePluginPorts(vms []serverObj.ServerObj) (pluginPortMap map[int]int, err error) {
	pluginPortMap = make(map[int]int)
	for i, v := range vms {
		if !v.NeedPluginPort() {
			continue
		}
		//find a port that not be occupied
		var port int
		for {
			// Find a port >= 30000
			r := 30000 + common.RandInt(35535)
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%v", r))
			if err == nil {
				defer l.Close()
				port = l.Addr().(*net.TCPAddr).Port
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		pluginPortMap[i] = port
	}
	return pluginPortMap, nil
}

// EnsureCertPinsHook is wired by server/service to probe missing TOFU
// certificate pins for connected skip-cert-verify nodes before starting the core.
var EnsureCertPinsHook func(targets []serverObj.CertPinTarget)

func (p *Process) initObservedRefs(tmpl *Template) {
	if p == nil || tmpl == nil {
		return
	}
	tag2WhichIndex := make(map[string]int, len(tmpl.OutboundTags))
	outboundTag2Ref := make(map[string]map[string]configure.NodeRef)
	tag2Ref := make(map[string]configure.NodeRef, len(tmpl.OutboundTags))
	for i, tag := range tmpl.OutboundTags {
		if tag == "" {
			continue
		}
		tag2WhichIndex[tag] = i
		if i < len(tmpl.OutboundRefs) && tmpl.OutboundRefs[i].ID > 0 {
			ref := tmpl.OutboundRefs[i]
			outboundName := ref.Outbound
			if outboundName == "" {
				outboundName = configure.DefaultOutboundName
			}
			ref.Outbound = outboundName
			if outboundTag2Ref[outboundName] == nil {
				outboundTag2Ref[outboundName] = make(map[string]configure.NodeRef)
			}
			outboundTag2Ref[outboundName][tag] = ref
			tag2Ref[tag] = ref
		}
	}
	p.tag2WhichIndex = tag2WhichIndex
	if len(tag2Ref) > 0 {
		p.outboundTag2Ref = outboundTag2Ref
		p.tag2Ref = tag2Ref
	}
}

func (p *Process) resolveObservedRef(outboundName, tag string, cachedRefs []*configure.NodeRef) (configure.NodeRef, bool) {
	if p == nil || tag == "" {
		return configure.NodeRef{}, false
	}
	if len(p.outboundTag2Ref) > 0 || len(p.tag2Ref) > 0 {
		if outboundName != "" {
			if byTag := p.outboundTag2Ref[outboundName]; byTag != nil {
				if ref, ok := byTag[tag]; ok {
					return ref, true
				}
			}
		}
		if ref, ok := p.tag2Ref[tag]; ok {
			return ref, true
		}
		return configure.NodeRef{}, false
	}
	index, ok := p.tag2WhichIndex[tag]
	if !ok || index < 0 || index >= len(cachedRefs) || cachedRefs[index] == nil {
		return configure.NodeRef{}, false
	}
	return *cachedRefs[index], true
}

func getConnectedServerObjs() ([]serverObj.ServerObj, []serverInfo, error) {
	return getConnectedServerObjsWithSetting(nil)
}

func getConnectedServerObjsWithSetting(setting *configure.Setting) ([]serverObj.ServerObj, []serverInfo, error) {
	if setting == nil {
		setting = configure.GetSettingNotNil()
	}
	css := configure.GetConnectedServers()
	if css.Len() == 0 { //no connected server. stop v2ray-core.
		return nil, nil, nil
	}
	serverInfos := make([]serverInfo, 0, css.Len())
	loc := configure.NewLocator()
	var firstLocateErr error
	for _, cs := range css.Get() {
		var sub *configure.SubscriptionRaw
		if cs.TYPE == configure.SubscriptionServerType {
			subs := loc.Subscriptions()
			if cs.Sub >= 0 && cs.Sub < len(subs) {
				if subs[cs.Sub].Disabled {
					continue
				}
				sub = &subs[cs.Sub]
			}
		}
		sr, err := loc.Locate(cs)
		if err != nil {
			if firstLocateErr == nil {
				firstLocateErr = err
			}
			log.Warn("[v2ray] skipping unlocatable connected node (%s sub=%d id=%d outbound=%q): %v", cs.TYPE, cs.Sub, cs.ID, cs.Outbound, err)
			continue
		}
		if sr == nil || sr.ServerObj == nil {
			if firstLocateErr == nil {
				firstLocateErr = fmt.Errorf("connected server (%s sub=%d id=%d) has no configuration", cs.TYPE, cs.Sub, cs.ID)
			}
			log.Warn("[v2ray] skipping empty connected node (%s sub=%d id=%d outbound=%q)", cs.TYPE, cs.Sub, cs.ID, cs.Outbound)
			continue
		}
		var nodeDns string
		if sub != nil {
			nodeDns = sub.NodeDns
		}
		serverInfos = append(serverInfos, serverInfo{
			Info:           sr.ServerObj,
			OutboundName:   cs.Outbound,
			Ref:            *cs,
			NodeDns:        nodeDns,
			AutoPinEnabled: configure.EffectiveAutoPinCert(setting, sub),
		})
	}
	if len(serverInfos) == 0 && firstLocateErr != nil {
		return nil, nil, firstLocateErr
	}
	serverInfos = applySelection(serverInfos, func(outbound string) string {
		return configure.GetOutboundSetting(outbound).Selected
	})
	serverObjs := make([]serverObj.ServerObj, 0, len(serverInfos))
	for _, info := range serverInfos {
		serverObjs = append(serverObjs, info.Info)
	}
	return serverObjs, serverInfos, nil
}

// applySelection keeps, for a group whose setting selects one member, only
// that member; a selection matching no member leaves the group balanced.
func applySelection(serverInfos []serverInfo, selectedOf func(outbound string) string) []serverInfo {
	selected := make(map[string]string)
	matched := make(map[string]bool)
	for _, info := range serverInfos {
		if _, ok := selected[info.OutboundName]; !ok {
			selected[info.OutboundName] = selectedOf(info.OutboundName)
		}
		link := selected[info.OutboundName]
		if link != "" && info.Info.ExportToURL() == link {
			matched[info.OutboundName] = true
		}
	}
	kept := serverInfos[:0]
	for _, info := range serverInfos {
		if matched[info.OutboundName] && info.Info.ExportToURL() != selected[info.OutboundName] {
			continue
		}
		kept = append(kept, info)
	}
	return kept
}

func NewTemplateFromConnectedServers(setting *configure.Setting) (tmpl *Template, err error) {
	//read the database and convert to the v2ray-core template
	effectiveSetting := setting
	if effectiveSetting == nil {
		effectiveSetting = configure.GetSettingNotNil()
	}
	serverObjs, serverInfos, err := getConnectedServerObjsWithSetting(effectiveSetting)
	if err != nil {
		return nil, err
	}
	if len(serverObjs) == 0 {
		return nil, NoConnectedServerErr
	}
	if hook := EnsureCertPinsHook; hook != nil {
		var targets []serverObj.CertPinTarget
		for _, info := range serverInfos {
			if !info.AutoPinEnabled {
				continue
			}
			if target, ok := serverObj.ShouldAutoPin(info.Info); ok {
				targets = append(targets, target)
			}
		}
		if len(targets) > 0 {
			hook(targets)
		}
	}
	var pluginPorts map[int]int
	if pluginPorts, err = findAvailablePluginPorts(serverObjs); err != nil {
		return nil, err
	}
	for i := range serverInfos {
		if port, ok := pluginPorts[i]; ok {
			serverInfos[i].PluginPort = port
		}
	}
	tmpl, err = NewTemplate(serverInfos, setting)
	if err != nil {
		return nil, err
	}
	return tmpl, nil
}

func UpdateV2RayConfig() (err error) {
	tmpl, err := NewTemplateFromConnectedServers(nil)
	if err != nil {
		if errors.Is(err, NoConnectedServerErr) {
			//no servers are selected, which means to stop the v2ray-core
			ProcessManager.Stop(true)
			return nil
		}
		return err
	}
	err = ProcessManager.Start(tmpl)
	if err != nil {
		return err
	}
	return
}

// rollback 回滚已启动的组件。
// 注意：透明代理规则回滚由 processManager.afterStart 的 defer 处理。
func (p *Process) rollback(stage int) {
	if stage == 1 {
		// xray 已启动 → 回滚
		if p.procCancel != nil {
			p.expectedStop.Store(true)
			p.procCancel()
			p.procCancel = nil
		}
	}
}
