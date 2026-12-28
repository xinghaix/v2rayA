//go:build !linux
// +build !linux

package v2ray

func applyTproxyBridgeNf(disable bool, ipv6 bool) {}

func restoreTproxyBridgeNf() {}
