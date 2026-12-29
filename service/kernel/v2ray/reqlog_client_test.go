package v2ray

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestReqLogClientReceivesOver4MiBSnapshot(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Build a realistic 5000-record QueryResponse exceeding gRPC's default 4 MiB receive cap.
	records := make([]RequestRecord, 5000)
	longPath := "/" + strings.Repeat("a", 490)
	for i := range records {
		records[i] = RequestRecord{
			ID:             uint64(i + 1),
			Seq:            uint64(i + 1),
			TimestampMs:    1700000000000 + int64(i),
			Kind:           "http",
			Network:        "TCP",
			Protocol:       "HTTP/1.1",
			Method:         "GET",
			Host:           "static.example.test",
			Port:           80,
			Path:           longPath,
			OriginalTarget: "static.example.test:80",
			Status:         "closed",
			HTTPStatus:     200,
			InboundTag:     "http",
			SourceAddr:     "127.0.0.1:50512",
			RuleTag:        "rule-1",
			OutboundTag:    "proxy",
			Chain:          []RequestChainHop{{Tag: "proxy", Proto: "http", Role: "outbound"}},
		}
	}
	payload, err := json.Marshal(RequestQueryResponse{
		State: RequestState{
			Enabled:    true,
			Capacity:   5000,
			TotalCount: 5000,
			LatestSeq:  5000,
		},
		Records:  records,
		FullSync: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) <= 4<<20 {
		t.Fatalf("test fixture must exceed 4 MiB, got %d bytes", len(payload))
	}

	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ interface{}, stream grpc.ServerStream) error {
		in := new(wrapperspb.BytesValue)
		if err := stream.RecvMsg(in); err != nil {
			return err
		}
		return stream.SendMsg(wrapperspb.Bytes(payload))
	}))
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	port := ln.Addr().(*net.TCPAddr).Port
	var out RequestQueryResponse
	if err := invokeReqLog(context.Background(), port, "Query", RequestQuery{}, &out); err != nil {
		t.Fatalf("invokeReqLog failed on %d-byte snapshot: %v", len(payload), err)
	}
	if len(out.Records) != 5000 || !out.FullSync {
		t.Fatalf("unexpected decoded snapshot: records=%d fullSync=%v", len(out.Records), out.FullSync)
	}
}
