//go:build linux

package iptables

import (
	"errors"
	"sync"
	"time"

	"github.com/v2rayA/v2rayA/pkg/util/log"
	"golang.org/x/sys/unix"
)

const netlinkDebounceWindow = 50 * time.Millisecond

func openNetlinkAddrSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR,
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (w *LocalIPWatcher) start(interval time.Duration) {
	nlFD, err := openNetlinkAddrSocket()
	if err != nil {
		log.Warn("iptables: netlink IP watcher unavailable (%v), falling back to %s polling", err, interval)
		w.startTickerLoop(interval)
		return
	}

	var wakePipe [2]int
	if err := unix.Pipe2(wakePipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		_ = unix.Close(nlFD)
		log.Warn("iptables: netlink wakeup pipe failed (%v), falling back to %s polling", err, interval)
		w.startTickerLoop(interval)
		return
	}

	// Bind before initial SyncIP so any address change racing with startup is
	// queued in the netlink socket and processed right after the baseline scan.
	w.SyncIP()

	var wakeMu sync.Mutex
	wakeClosed := false
	w.stopHook = func() {
		wakeMu.Lock()
		if !wakeClosed {
			_, _ = unix.Write(wakePipe[1], []byte{1})
		}
		wakeMu.Unlock()
	}

	go func() {
		defer func() {
			wakeMu.Lock()
			wakeClosed = true
			_ = unix.Close(wakePipe[1])
			wakeMu.Unlock()
			_ = unix.Close(wakePipe[0])
			_ = unix.Close(nlFD)
		}()

		buf := make([]byte, 8192)
		fds := []unix.PollFd{
			{Fd: int32(nlFD), Events: unix.POLLIN},
			{Fd: int32(wakePipe[0]), Events: unix.POLLIN},
		}

		for {
			fds[0].Revents = 0
			fds[1].Revents = 0
			_, err := unix.Poll(fds, -1)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if fds[1].Revents != 0 {
				return
			}
			if fds[0].Revents == 0 {
				continue
			}

			// Drain all queued netlink notifications (ENOBUFS triggers a full resync).
			needSync := false
			for {
				n, _, rerr := unix.Recvfrom(nlFD, buf, unix.MSG_DONTWAIT)
				if n > 0 {
					needSync = true
					continue
				}
				if errors.Is(rerr, unix.ENOBUFS) {
					needSync = true
					continue
				}
				if errors.Is(rerr, unix.EINTR) {
					continue
				}
				break
			}
			if !needSync {
				continue
			}

			// Coalesce bursty interface address changes over a short window.
			timer := time.NewTimer(netlinkDebounceWindow)
			select {
			case <-w.done:
				timer.Stop()
				return
			case <-timer.C:
			}
			// Drain any additional messages that arrived during the debounce window.
			for {
				n, _, rerr := unix.Recvfrom(nlFD, buf, unix.MSG_DONTWAIT)
				if n > 0 || errors.Is(rerr, unix.ENOBUFS) || errors.Is(rerr, unix.EINTR) {
					continue
				}
				break
			}
			w.SyncIP()
		}
	}()
}
