package web

import (
	"errors"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadCacheReusesValueUntilExpiry(t *testing.T) {
	cache := newReadCache()
	current := time.Unix(1000, 0)
	cache.now = func() time.Time { return current }
	calls := 0
	load := func() (int, error) { calls++; return calls, nil }

	first, _ := cachedValue(cache, "k", time.Minute, load)
	second, _ := cachedValue(cache, "k", time.Minute, load)
	if first != 1 || second != 1 || calls != 1 {
		t.Fatalf("expected one load, got values %d/%d after %d calls", first, second, calls)
	}
	current = current.Add(61 * time.Second)
	third, _ := cachedValue(cache, "k", time.Minute, load)
	if third != 2 {
		t.Fatalf("expected reload after expiry, got %d", third)
	}
}

func TestReadCacheInvalidateDropsEntries(t *testing.T) {
	cache := newReadCache()
	calls := 0
	load := func() (int, error) { calls++; return calls, nil }
	_, _ = cachedValue(cache, "k", time.Hour, load)
	cache.invalidate()
	value, _ := cachedValue(cache, "k", time.Hour, load)
	if value != 2 {
		t.Fatalf("expected a fresh load after invalidate, got %d", value)
	}
}

func TestReadCacheKeepsErrorsBriefly(t *testing.T) {
	cache := newReadCache()
	current := time.Unix(1000, 0)
	cache.now = func() time.Time { return current }
	calls := 0
	load := func() (int, error) { calls++; return 0, errors.New("helper down") }

	if _, err := cachedValue(cache, "k", time.Hour, load); err == nil {
		t.Fatal("expected the load error")
	}
	if _, err := cachedValue(cache, "k", time.Hour, load); err == nil || calls != 1 {
		t.Fatalf("expected cached error without a new call, calls=%d", calls)
	}
	current = current.Add(6 * time.Second)
	_, _ = cachedValue(cache, "k", time.Hour, load)
	if calls != 2 {
		t.Fatalf("expected error to expire after a few seconds, calls=%d", calls)
	}
}

func TestReadCacheSharesConcurrentLoad(t *testing.T) {
	cache := newReadCache()
	var calls int32
	release := make(chan struct{})
	load := func() (int, error) {
		atomic.AddInt32(&calls, 1)
		<-release
		return 7, nil
	}
	var wg sync.WaitGroup
	results := make([]int, 5)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], _ = cachedValue(cache, "k", time.Minute, load)
		}(i)
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("expected one shared load, got %d", calls)
	}
	for _, value := range results {
		if value != 7 {
			t.Fatalf("expected every caller to get 7, got %v", results)
		}
	}
}

func TestRequestMayMutate(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   bool
	}{
		{"GET", "/sites", false},
		{"HEAD", "/", false},
		{"POST", "/sites/details", true},
		{"GET", "/sites/details/terminal-ws", true},
	}
	for _, tc := range cases {
		request := httptest.NewRequest(tc.method, tc.path, nil)
		if got := requestMayMutate(request); got != tc.want {
			t.Fatalf("%s %s: expected %v, got %v", tc.method, tc.path, tc.want, got)
		}
	}
}
