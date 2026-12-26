package main

import (
	"context"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type captureDispatcher struct {
	lastCtx context.Context
}

func (d *captureDispatcher) Type() interface{} { return nil }
func (d *captureDispatcher) Start() error      { return nil }
func (d *captureDispatcher) Close() error      { return nil }

func (d *captureDispatcher) Dispatch(ctx context.Context, _ xnet.Destination) (*transport.Link, error) {
	d.lastCtx = ctx
	r, w := pipe.New(pipe.WithSizeLimit(64 * 1024))
	return &transport.Link{Reader: r, Writer: w}, nil
}

func (d *captureDispatcher) DispatchLink(ctx context.Context, _ xnet.Destination, _ *transport.Link) error {
	d.lastCtx = ctx
	return nil
}

func TestXrayDispatcherStreamOutlivesCallerTimeoutUntilConnClosed(t *testing.T) {
	stub := &captureDispatcher{}
	adapter := &xrayDispatcherAdapter{dispatcher: stub}

	reqCtx, reqCancel := context.WithCancel(context.Background())
	conn, err := adapter.Dispatch(reqCtx, "tcp", "dns.google:443", "proxy")
	if err != nil {
		t.Fatalf("Dispatch failed: %v", err)
	}
	if stub.lastCtx == nil {
		t.Fatal("expected dispatched context")
	}

	// Cancelling the per-query dial/request context must keep the pooled stream alive.
	reqCancel()
	if err := stub.lastCtx.Err(); err != nil {
		t.Fatalf("dispatched stream context cancelled prematurely when caller context ended: %v", err)
	}

	// Closing the net.Conn must cancel the dispatched stream context immediately.
	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close failed: %v", err)
	}
	if stub.lastCtx.Err() == nil {
		t.Fatal("expected dispatched stream context to cancel on conn.Close()")
	}
}
