package reqlog

import (
	"testing"
	"time"
)

func TestTrackerIncrementalQueryZeroRecordAllocWhenIdleAndO1EstBytes(t *testing.T) {
	tr := NewTracker()
	defer tr.Close()

	enabled := true
	capVal := 2000
	tr.ApplyConfig(ConfigPatch{Enabled: &enabled, Capacity: &capVal})

	for i := 0; i < 1500; i++ {
		id, ok := tr.beginRecord(Record{
			Kind:        "tcp",
			Network:     "TCP",
			Host:        "example.com",
			Status:      "active",
			OutboundTag: "proxy",
		}, &liveHandle{startedAt: time.Now()})
		if !ok || id == 0 {
			t.Fatalf("beginRecord %d failed", i)
		}
		tr.appendHop(id, ChainHop{Tag: "proxy", Proto: "vless", Role: "outbound"})
		tr.finishRecord(id, nil, "closed", "", 12*time.Millisecond)
	}

	st := tr.State()
	if st.TotalCount != 1500 || st.EstMemoryBytes <= 0 {
		t.Fatalf("unexpected state: %+v", st)
	}
	// Verify O(1) incremental estRecordBytes matches an exact full recomputation.
	tr.mu.Lock()
	var exact int64
	for i := 0; i < tr.ringCount; i++ {
		exact += estimateEntryBytes(tr.ring[(tr.ringStart+i)%len(tr.ring)])
	}
	got := tr.estRecordBytes
	tr.mu.Unlock()
	if got != exact {
		t.Fatalf("incremental estRecordBytes = %d, exact recompute = %d", got, exact)
	}

	// Incremental Query at LatestSeq with 0 active connections must not allocate a 1500-Record slice.
	req := QueryRequest{SinceSeq: st.LatestSeq, Limit: 2000}
	res := tr.Query(req)
	if res.FullSync || len(res.Records) != 0 || cap(res.Records) != 0 {
		t.Fatalf("idle incremental Query allocated records: fullSync=%v len=%d cap=%d", res.FullSync, len(res.Records), cap(res.Records))
	}

	// Shrink capacity and verify incremental estRecordBytes stays exact after eviction.
	small := 200
	tr.ApplyConfig(ConfigPatch{Capacity: &small})
	tr.mu.Lock()
	exact = 0
	for i := 0; i < tr.ringCount; i++ {
		exact += estimateEntryBytes(tr.ring[(tr.ringStart+i)%len(tr.ring)])
	}
	got = tr.estRecordBytes
	tr.mu.Unlock()
	if got != exact {
		t.Fatalf("post-shrink estRecordBytes = %d, exact = %d", got, exact)
	}
}
