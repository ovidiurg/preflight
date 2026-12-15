package cache

import (
	"sync"
	"testing"
	"time"
)

func TestGetSetExpiry(t *testing.T) {
	c := New(20*time.Millisecond, 10)
	c.Set("k", "v")
	if v, ok := c.Get("k"); !ok || v != "v" {
		t.Fatalf("Get = %v, %v", v, ok)
	}
	time.Sleep(40 * time.Millisecond)
	if _, ok := c.Get("k"); ok {
		t.Fatal("entry should have expired")
	}
	if c.Len() != 0 {
		t.Fatalf("Len = %d after expiry", c.Len())
	}
}

func TestEviction(t *testing.T) {
	c := New(time.Minute, 2)
	c.Set("a", 1)
	c.Set("b", 2)
	c.Set("c", 3)
	if n := c.Len(); n > 2 {
		t.Fatalf("Len = %d, want <= 2", n)
	}
}

func TestConcurrent(t *testing.T) {
	c := New(time.Minute, 100)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c.Set("k", i)
			_, _ = c.Get("k")
		}(i)
	}
	wg.Wait()
	if c.Len() > 100 {
		t.Fatalf("Len = %d", c.Len())
	}
}
