package events

import (
	"sync"
	"testing"
)

func TestCancelIsIdempotentAndClosesSubscription(t *testing.T) {
	b := NewBus()
	ch, cancel := b.Subscribe("device")
	cancel()
	cancel()
	if _, ok := <-ch; ok {
		t.Fatal("canceled channel was not closed")
	}
	b.Publish("device", Event{Type: TypeSessionJoined})
	retained, _ := b.Poll("device", 0)
	if len(retained) != 1 {
		t.Fatal("poll must retain events without subscribers")
	}
}

func TestPublishConcurrentWithCancel(t *testing.T) {
	b := NewBus()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		_, cancel := b.Subscribe("device")
		wg.Add(2)
		go func() {
			defer wg.Done()
			b.Publish("device", Event{Type: TypeSessionJoined})
		}()
		go func() {
			defer wg.Done()
			cancel()
			cancel()
		}()
	}
	wg.Wait()
	retained, _ := b.Poll("device", 0)
	if len(retained) != 100 {
		t.Fatalf("want 100 events, got %d", len(retained))
	}
}
