package v2ray

import (
	"testing"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db/configure"
)

func TestCanKeepTransparentAcrossReloadLocked(t *testing.T) {
	prevEnv := *conf.GetEnvironmentConfig()
	env := prevEnv
	env.CoreHook = ""
	env.TransparentHook = ""
	env.Lite = false
	conf.SetConfig(env)
	t.Cleanup(func() { conf.SetConfig(prevEnv) })

	mkTemplate := func(mode configure.TransparentMode, typ configure.TransparentType) *Template {
		return &Template{
			Setting: &configure.Setting{
				Transparent:     mode,
				TransparentType: typ,
			},
		}
	}

	var m CoreProcessManager
	m.transparentOn.Store(true)
	oldTproxy := &Process{template: mkTemplate(configure.TransparentWhitelist, configure.TransparentTproxy)}
	newTproxy := mkTemplate(configure.TransparentGfwlist, configure.TransparentTproxy)
	newRedir := mkTemplate(configure.TransparentWhitelist, configure.TransparentRedirect)
	newTun := mkTemplate(configure.TransparentWhitelist, configure.TransparentTun)
	newOff := mkTemplate(configure.TransparentClose, configure.TransparentTproxy)

	if !m.canKeepTransparentAcrossReloadLocked(oldTproxy, newTproxy) {
		t.Fatal("expected same-mode TPROXY reload without hooks to keep transparent rules")
	}
	if m.canKeepTransparentAcrossReloadLocked(oldTproxy, newRedir) {
		t.Fatal("mode switch TPROXY -> Redirect must NOT keep transparent rules")
	}
	if m.canKeepTransparentAcrossReloadLocked(oldTproxy, newTun) {
		t.Fatal("mode switch TPROXY -> TUN must NOT keep transparent rules")
	}
	if m.canKeepTransparentAcrossReloadLocked(oldTproxy, newOff) {
		t.Fatal("disabling transparent proxy must NOT keep transparent rules")
	}

	m.networkPaused = true
	if m.canKeepTransparentAcrossReloadLocked(oldTproxy, newTproxy) {
		t.Fatal("networkPaused reload must NOT keep transparent rules")
	}
	m.networkPaused = false

	m.transparentOn.Store(false)
	if m.canKeepTransparentAcrossReloadLocked(oldTproxy, newTproxy) {
		t.Fatal("reload without active transparentOn must NOT keep transparent rules")
	}
	m.transparentOn.Store(true)

	withHook := env
	withHook.TransparentHook = "/bin/true"
	conf.SetConfig(withHook)
	if m.canKeepTransparentAcrossReloadLocked(oldTproxy, newTproxy) {
		t.Fatal("reload with TransparentHook must NOT skip hook lifecycle")
	}
}
