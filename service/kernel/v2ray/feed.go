package v2ray

import (
	"context"
	"sync"
	"time"
)

type Feed struct {
	boxes   map[string][]*chan Message
	waiters map[string]chan struct{}
	mu      sync.Mutex
	boxSize int
}
type Message struct {
	ProduceTime int64
	Product     string
	Body        interface{}
}
type Box struct {
	Messages chan Message
	Cancel   func()
}

func NewSubscriptions(boxSize int) *Feed {
	if boxSize <= 0 {
		return nil
	}
	return &Feed{
		boxes:   make(map[string][]*chan Message),
		waiters: make(map[string]chan struct{}),
		boxSize: boxSize,
	}
}

func (s *Feed) BoxSize() int {
	return s.boxSize
}

func (s *Feed) RegisterProduct(product string) {
	s.mu.Lock()
	s.boxes[product] = nil
	s.mu.Unlock()
}

// SubscriberCount reports the current number of active subscribers for product.
func (s *Feed) SubscriberCount(product string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.boxes[product])
}

// SubscriberWakeCh returns a channel that is closed immediately if product
// already has subscribers, or as soon as a subscriber attaches.
func (s *Feed) SubscriberWakeCh(product string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.boxes[product]) > 0 {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	ch := s.waiters[product]
	if ch == nil {
		ch = make(chan struct{})
		s.waiters[product] = ch
	}
	return ch
}

// WaitForSubscriber blocks until product has at least one subscriber or ctx is done.
func (s *Feed) WaitForSubscriber(ctx context.Context, product string) bool {
	for {
		s.mu.Lock()
		if len(s.boxes[product]) > 0 {
			s.mu.Unlock()
			return true
		}
		ch := s.waiters[product]
		if ch == nil {
			ch = make(chan struct{})
			s.waiters[product] = ch
		}
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

func (s *Feed) SubscribeMessage(product string) (box *Box) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.boxes[product]; !ok {
		return nil
	}
	messages := make(chan Message, s.boxSize)
	s.boxes[product] = append(s.boxes[product], &messages)
	if ch, ok := s.waiters[product]; ok {
		close(ch)
		delete(s.waiters, product)
	}
	index := len(s.boxes[product]) - 1
	cancel := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if index >= len(s.boxes[product]) || s.boxes[product][index] != &messages {
			index = -1
			for i := range s.boxes[product] {
				if s.boxes[product][i] == &messages {
					index = i
					break
				}
			}
		}
		if index == -1 {
			// the cancel function is invoked more than once
			return
		}
		close(*s.boxes[product][index])
		s.boxes[product] = append(s.boxes[product][:index], s.boxes[product][index+1:]...)
	}
	return &Box{
		Messages: messages,
		Cancel:   cancel,
	}
}

func (s *Feed) ProductMessage(product string, message interface{}) (numConsumer int) {
	msg := Message{
		ProduceTime: time.Now().Unix(),
		Body:        message,
		Product:     product,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	consumers, ok := s.boxes[product]
	if !ok {
		return 0
	}
	var cnt int
	for _, consumer := range consumers {
		select {
		case *consumer <- msg:
			cnt++
		default:
		}
	}
	return cnt
}
