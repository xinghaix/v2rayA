package service

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
)

const (
	writeWait = v2ray.ApiFeedInterval
	// WsCloseSessionRevoked is an RFC 6455 application close code (4000-4999)
	// telling connected clients that their session token has been revoked.
	WsCloseSessionRevoked = 4401
	closeWriteWait        = 200 * time.Millisecond
	wsControlMaxBytes     = 4096
)

type MessageHandler struct {
	conn *websocket.Conn

	subMu  sync.Mutex
	closed bool
	cancels map[string]func()
	outCh  chan v2ray.Message
	doneCh chan struct{}
}
type Message struct {
	ProduceTime int64       `json:"produce_time"`
	Type        string      `json:"type"`
	Body        interface{} `json:"body"`
}

type wsClientControlMsg struct {
	Type   string   `json:"type"`
	Topics []string `json:"topics"`
}

var (
	activeMessageHandlersMu sync.Mutex
	activeMessageHandlers   = make(map[*MessageHandler]struct{})
)

func registerMessageHandler(h *MessageHandler) {
	activeMessageHandlersMu.Lock()
	activeMessageHandlers[h] = struct{}{}
	activeMessageHandlersMu.Unlock()
}

func unregisterMessageHandler(h *MessageHandler) {
	activeMessageHandlersMu.Lock()
	delete(activeMessageHandlers, h)
	activeMessageHandlersMu.Unlock()
}

// CloseAllMessageHandlers disconnects every active WebSocket client with
// WsCloseSessionRevoked so already-upgraded connections stop receiving updates
// and idle browsers can immediately sign out without polling.
func CloseAllMessageHandlers() {
	activeMessageHandlersMu.Lock()
	handlers := make([]*MessageHandler, 0, len(activeMessageHandlers))
	for h := range activeMessageHandlers {
		handlers = append(handlers, h)
		delete(activeMessageHandlers, h)
	}
	activeMessageHandlersMu.Unlock()
	if len(handlers) == 0 {
		return
	}
	closePayload := websocket.FormatCloseMessage(WsCloseSessionRevoked, "session revoked")
	var wg sync.WaitGroup
	for _, h := range handlers {
		wg.Add(1)
		go func(h *MessageHandler) {
			defer wg.Done()
			_ = h.conn.WriteControl(websocket.CloseMessage, closePayload, time.Now().Add(closeWriteWait))
			_ = h.conn.Close()
		}(h)
	}
	wg.Wait()
}

func NewMessageHandler(conn *websocket.Conn) *MessageHandler {
	h := &MessageHandler{
		conn:    conn,
		cancels: make(map[string]func(), len(v2ray.ApiProducts)),
		outCh:   make(chan v2ray.Message, v2ray.ApiFeedBoxSize*len(v2ray.ApiProducts)),
		doneCh:  make(chan struct{}),
	}
	// Subscribe to all products by default for backward compatibility with
	// clients that do not send explicit topic subscription control frames.
	h.setTopics(v2ray.ApiProducts)
	registerMessageHandler(h)
	return h
}

func isValidApiProduct(topic string) bool {
	for _, p := range v2ray.ApiProducts {
		if p == topic {
			return true
		}
	}
	return false
}

// setTopics updates the active ApiFeed subscriptions for this WebSocket client.
// "running_state" and "catalog_changed" always remain subscribed so core state
// and catalog invalidations are never dropped even on background or non-dashboard tabs.
func (h *MessageHandler) setTopics(topics []string) {
	desired := map[string]struct{}{
		"running_state":   {},
		"catalog_changed": {},
	}
	for _, t := range topics {
		if isValidApiProduct(t) {
			desired[t] = struct{}{}
		}
	}

	h.subMu.Lock()
	defer h.subMu.Unlock()
	if h.closed {
		return
	}
	for prod, cancel := range h.cancels {
		if _, keep := desired[prod]; !keep {
			cancel()
			delete(h.cancels, prod)
		}
	}
	for prod := range desired {
		if _, exists := h.cancels[prod]; !exists {
			if cancel := v2ray.ApiFeed.SubscribeInto(prod, h.outCh); cancel != nil {
				h.cancels[prod] = cancel
			}
		}
	}
}

// CloseWithCode sends a bounded RFC 6455 close control frame before closing.
func (h *MessageHandler) CloseWithCode(code int, reason string) {
	_ = h.conn.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(code, reason),
		time.Now().Add(closeWriteWait),
	)
	h.Close()
}

// Close unregisters the handler, cancels feed subscriptions, and closes the socket.
func (h *MessageHandler) Close() {
	unregisterMessageHandler(h)
	h.subMu.Lock()
	if !h.closed {
		h.closed = true
		for prod, cancel := range h.cancels {
			cancel()
			delete(h.cancels, prod)
		}
		close(h.doneCh)
	}
	h.subMu.Unlock()
	_ = h.conn.Close()
}

// Read should be invoked only once
func (h *MessageHandler) Read() {
	defer h.Close()
	h.conn.SetReadLimit(wsControlMaxBytes)
	for {
		msgType, payload, err := h.conn.ReadMessage()
		if err != nil {
			break
		}
		if msgType != websocket.TextMessage || len(payload) == 0 {
			continue
		}
		var ctrl wsClientControlMsg
		if json.Unmarshal(payload, &ctrl) == nil && ctrl.Type == "subscribe" {
			h.setTopics(ctrl.Topics)
		}
	}
}

// Write should be invoked only once
func (h *MessageHandler) Write() {
	defer h.Close()
	for {
		select {
		case <-h.doneCh:
			return
		case msg := <-h.outCh:
			_ = h.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := h.conn.WriteJSON(Message{
				ProduceTime: msg.ProduceTime,
				Type:        msg.Product,
				Body:        msg.Body,
			}); err != nil {
				return
			}
		}
	}
}
