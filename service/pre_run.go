package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/pkg/util/log"
	"github.com/v2rayA/v2rayA/server/router"
	"github.com/v2rayA/v2rayA/server/service"
)

var recoverHostState = v2ray.RecoverHostState

// recoverPendingHostState tears down what a start that never committed
// left on the host. A teardown that fails is logged, not fatal: refusing
// to start would leave the same state behind with no service to fix it.
func recoverPendingHostState() {
	state, err := configure.GetHostState()
	if err != nil {
		log.Warn("read pending host state: %v", err)
		return
	}
	if state == nil {
		var snapshot interface{}
		found, err := configure.GetSystemProxySnapshot(&snapshot)
		if err != nil || !found {
			return
		}
		state = &configure.HostState{TransparentType: configure.TransparentSystemProxy}
	}
	log.Warn("recovering host state left by an interrupted start (transparent %v)", state.TransparentType)
	if err := recoverHostState(state); err != nil {
		// The marker stays so the next start tries again.
		log.Warn("recover host state: %v", err)
		return
	}
	if err := configure.SetHostState(nil); err != nil {
		log.Warn("clear pending host state: %v", err)
	}
}

func run() error {
	recoverPendingHostState()
	setting := configure.GetSettingNotNil()
	service.ApplyServiceMemoryMode(configure.ResolveMemoryMode(setting))
	if configure.MigrateOpenWrtBridgeExclusion(setting, common.IsOpenWrt()) {
		if err := configure.SetSetting(setting); err != nil {
			return fmt.Errorf("migrate OpenWrt TPROXY interface exclusions: %w", err)
		}
		log.Info("migrated the OpenWrt TPROXY exclusions to include LAN bridge traffic")
	}
	stopAutomation := func() {}
	stopAutoStart := func() {}
	stopCertPinMonitor := func() {}
	cleanup := func() {
		stopAutoStart()
		stopAutomation()
		stopCertPinMonitor()
		fmt.Println("Quitting...")
		v2ray.ProcessManager.CheckAndStopTransparentProxy(nil)
		v2ray.ProcessManager.Stop(false)
		_ = db.Close()
	}

	// Repair what a crashed or killed previous run left in the operating
	// system before anything else, whether or not the core is started.
	v2ray.CleanupTunResidual()
	common.ReleaseIdleMemory()

	// Check the last kernel exit status and persisted auto-start policy.
	lastExit := configure.GetLastKernelExitStatus()
	wasRunning := configure.GetRunning()
	stopAutoStart = service.StartStartupAutoStart(setting, wasRunning, lastExit)
	stopAutomation = service.StartAutomation()
	stopCertPinMonitor = service.StartCertPinMonitor()
	//w := configure.GetConnectedServers()
	//log.Println(err, ", which:", w)
	//_ = configure.ClearConnected()
	errch := make(chan error)
	// start server
	go func() {
		errch <- router.Run()
	}()
	// listen for signals to handle transparent proxy shutdown
	go func() {
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGKILL, syscall.SIGILL)
		<-sigs
		v2ray.ProcessManager.MarkShuttingDown()
		errch <- nil
	}()
	return waitForShutdown(errch, cleanup)
}

func waitForShutdown(errch <-chan error, cleanup func()) (err error) {
	defer cleanup()
	if err = <-errch; err != nil {
		return fmt.Errorf("run: %w", err)
	}
	return nil
}
