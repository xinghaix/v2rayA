package service

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

func TestMessageHandlerDynamicTopicSubscriptionScoping(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	handlerDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		h := NewMessageHandler(conn)
		go h.Write()
		h.Read()
		close(handlerDone)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	client, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer func() {
		_ = client.Close()
		<-handlerDone
	}()

	waitForCount := func(product string, want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if v2ray.ApiFeed.SubscriberCount(product) == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("ApiFeed.SubscriberCount(%q) = %d, want %d", product, v2ray.ApiFeed.SubscriberCount(product), want)
	}

	// Default subscription includes all 4 products for legacy clients.
	waitForCount("traffic", 1)
	waitForCount("observatory", 1)
	waitForCount("running_state", 1)
	waitForCount("catalog_changed", 1)

	// Narrow topics (simulating background tab or Settings/Logs view).
	if err := client.WriteJSON(map[string]any{
		"type":   "subscribe",
		"topics": []string{},
	}); err != nil {
		t.Fatalf("write narrow subscribe: %v", err)
	}
	waitForCount("traffic", 0)
	waitForCount("observatory", 0)
	// Essential control-plane topics always remain subscribed.
	waitForCount("running_state", 1)
	waitForCount("catalog_changed", 1)

	// Re-subscribe to traffic and verify frame delivery resumes immediately.
	if err := client.WriteJSON(map[string]any{
		"type":   "subscribe",
		"topics": []string{"running_state", "catalog_changed", "traffic"},
	}); err != nil {
		t.Fatalf("write traffic subscribe: %v", err)
	}
	waitForCount("traffic", 1)
	waitForCount("observatory", 0)

	v2ray.ApiFeed.ProductMessage("traffic", map[string]int{"up": 42})
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	var msg Message
	if err := client.ReadJSON(&msg); err != nil {
		t.Fatalf("ReadJSON after resubscribe: %v", err)
	}
	if msg.Type != "traffic" {
		t.Fatalf("received message type %q, want traffic", msg.Type)
	}
}
