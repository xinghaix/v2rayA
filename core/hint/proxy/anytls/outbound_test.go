package anytls

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/xtls/xray-core/common"
	xray_net "github.com/xtls/xray-core/common/net"
	xray_session "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type noopDialer struct{}

func (noopDialer) Dial(context.Context, xray_net.Destination) (stat.Connection, error) {
	return nil, errors.New("noop dialer")
}
func (noopDialer) DestIpAddress() xray_net.IP                             { return nil }
func (noopDialer) SetOutboundGateway(context.Context, *xray_session.Outbound) {}

var _ internet.Dialer = noopDialer{}
var _ common.Closable = (*Client)(nil)

func TestClientCloseStopsSessionClientAndIsIdempotent(t *testing.T) {
	client, err := NewClient(context.Background(), &ClientConfig{
		Address:  "127.0.0.1",
		Port:     8443,
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	sc, err := client.getOrCreateSessionClient(noopDialer{})
	if err != nil {
		t.Fatalf("getOrCreateSessionClient: %v", err)
	}
	if sc == nil {
		t.Fatal("expected non-nil session client")
	}

	if err := client.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	// Second Close must be idempotent.
	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Verify underlying session.Client was closed (its die context canceled so
	// idleCleanup terminates after its current sleep tick and CreateStream fails fast).
	if _, err := sc.CreateStream(context.Background()); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected closed session.Client to return io.ErrClosedPipe, got %v", err)
	}

	// Post-close calls must fail immediately without creating a new session client.
	if _, err := client.getOrCreateSessionClient(noopDialer{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe after Close, got %v", err)
	}
	if client.sessionCtx.Err() == nil {
		t.Fatal("expected sessionCtx to be canceled after Close")
	}
}
