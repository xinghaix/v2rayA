package service

import (
	"github.com/gorilla/websocket"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"sync"
	"time"
)

const (
	writeWait = v2ray.ApiFeedInterval
	// WsCloseSessionRevoked is an RFC 6455 application close code (4000-4999)
	// telling connected clients that their session token has been revoked.
	WsCloseSessionRevoked = 4401
	closeWriteWait        = 200 * time.Millisecond
)

type MessageHandler struct {
	conn  *websocket.Conn
	boxes map[string]*v2ray.Box
	// one writer goroutine per box; gorilla allows a single concurrent writer
	writeMu sync.Mutex
}
type Message struct {
	ProduceTime int64       `json:"produce_time"`
	Type        string      `json:"type"`
	Body        interface{} `json:"body"`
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
		conn:  conn,
		boxes: make(map[string]*v2ray.Box),
	}
	for _, product := range v2ray.ApiProducts {
		box := v2ray.ApiFeed.SubscribeMessage(product)
		h.boxes[product] = box
	}
	registerMessageHandler(h)
	return h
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
	for product := range h.boxes {
		h.boxes[product].Cancel()
	}
	_ = h.conn.Close()
}

// Read should be invoked only once
func (h *MessageHandler) Read() {
	defer h.Close()
	for {
		if _, _, err := h.conn.ReadMessage(); err != nil {
			//log.Println(err)
			break
		}
	}
}

// Write should be invoked only once
func (h *MessageHandler) Write() {
	defer func() {
		h.conn.Close()
	}()
	var wg sync.WaitGroup
	for _, box := range h.boxes {
		wg.Add(1)
		go func(box *v2ray.Box) {
			defer wg.Done()
			for msg := range box.Messages {
				h.writeMu.Lock()
				_ = h.conn.SetWriteDeadline(time.Now().Add(writeWait))
				err := h.conn.WriteJSON(Message{
					ProduceTime: msg.ProduceTime,
					Type:        msg.Product,
					Body:        msg.Body,
				})
				h.writeMu.Unlock()
				if err != nil {
					return
				}
			}
		}(box)
	}
	wg.Wait()
}
