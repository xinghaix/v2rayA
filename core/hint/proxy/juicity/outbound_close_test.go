package juicity

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	outbound_netproxy "github.com/daeuniverse/outbound/netproxy"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet"
)

type fakeClosableDialer struct {
	closed atomic.Int64
}

func (f *fakeClosableDialer) DialContext(context.Context, string, string) (outbound_netproxy.Conn, error) {
	return nil, errors.New("fake")
}

func (f *fakeClosableDialer) Close() error {
	f.closed.Add(1)
	return nil
}

var _ common.Closable = (*Client)(nil)

func TestClientCloseClosesDialerOnceAndRejectsPostClose(t *testing.T) {
	fake := &fakeClosableDialer{}
	client := &Client{
		newDialer: func(internet.Dialer) (outbound_netproxy.Dialer, error) {
			return fake, nil
		},
	}

	d, err := client.getOrCreateDialer(nil)
	if err != nil || d != fake {
		t.Fatalf("getOrCreateDialer got (%v, %v)", d, err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if fake.closed.Load() != 1 {
		t.Fatalf("expected underlying dialer Close called once, got %d", fake.closed.Load())
	}
	if _, err := client.getOrCreateDialer(nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe after Close, got %v", err)
	}
}
