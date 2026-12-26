package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupFetchHotfixDB(t *testing.T, linkCount int, linkURL string) {
	t.Helper()

	testDB, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	testDB.SetMaxOpenConns(1)

	for _, query := range []string{
		`CREATE TABLE main_links (
			id INTEGER PRIMARY KEY,
			title TEXT,
			url TEXT,
			target_inbounds TEXT,
			is_active INTEGER,
			cycle_end TEXT
		)`,
		`CREATE TABLE cached_configs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			link_id INTEGER DEFAULT 0,
			inbound_id TEXT,
			raw_config TEXT
		)`,
	} {
		if _, err := testDB.Exec(query); err != nil {
			testDB.Close()
			t.Fatalf("create test schema: %v", err)
		}
	}

	for i := 1; i <= linkCount; i++ {
		if _, err := testDB.Exec(
			`INSERT INTO main_links (id, title, url, target_inbounds, is_active, cycle_end)
			 VALUES (?, ?, ?, 'all', 1, '')`,
			i,
			fmt.Sprintf("test-link-%d", i),
			linkURL,
		); err != nil {
			testDB.Close()
			t.Fatalf("insert test link %d: %v", i, err)
		}
	}

	oldDB := db
	oldDelay := SUB_AGG_FETCH_DELAY_MS
	fetchAndCacheMu.Lock()
	if fetchAndCacheRunning {
		fetchAndCacheMu.Unlock()
		testDB.Close()
		t.Fatal("fetchAndCache is already running before test setup")
	}
	fetchAndCachePending = false
	fetchAndCacheMu.Unlock()

	dbLock.Lock()
	db = testDB
	dbLock.Unlock()

	t.Cleanup(func() {
		fetchAndCacheMu.Lock()
		fetchAndCachePending = false
		fetchAndCacheMu.Unlock()

		dbLock.Lock()
		db = oldDB
		dbLock.Unlock()

		SUB_AGG_FETCH_DELAY_MS = oldDelay
		if err := testDB.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
}

func TestFetchDelayDurationConfiguration(t *testing.T) {
	oldDelay := SUB_AGG_FETCH_DELAY_MS
	t.Cleanup(func() { SUB_AGG_FETCH_DELAY_MS = oldDelay })

	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "default on invalid value", value: "not-a-number", want: 4 * time.Second},
		{name: "zero disables delay", value: "0", want: 0},
		{name: "negative disables delay", value: "-10", want: 0},
		{name: "configured delay", value: "30", want: 30 * time.Millisecond},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			SUB_AGG_FETCH_DELAY_MS = tt.value
			if got := fetchDelayDuration(); got != tt.want {
				t.Fatalf("fetchDelayDuration() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFetchAndCacheAppliesDelayBetweenRequests(t *testing.T) {
	const linkCount = 3
	var mu sync.Mutex
	requestTimes := make([]time.Time, 0, linkCount)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requestTimes = append(requestTimes, time.Now())
		mu.Unlock()
		_, _ = fmt.Fprintln(w, "vless://test@example.com:443")
	}))
	defer server.Close()

	setupFetchHotfixDB(t, linkCount, server.URL)
	SUB_AGG_FETCH_DELAY_MS = "30"

	fetchAndCache()

	mu.Lock()
	gotTimes := append([]time.Time(nil), requestTimes...)
	mu.Unlock()
	if len(gotTimes) != linkCount {
		t.Fatalf("received %d HTTP requests, want %d", len(gotTimes), linkCount)
	}

	for i := 1; i < len(gotTimes); i++ {
		gap := gotTimes[i].Sub(gotTimes[i-1])
		if gap < 25*time.Millisecond {
			t.Errorf("request gap %d = %v, want at least 25ms for configured 30ms delay", i, gap)
		}
	}
}

func TestFetchAndCacheCoalescesConcurrentCallsWithoutOverlap(t *testing.T) {
	const linkCount = 2
	var requestCount atomic.Int64
	var activeRequests atomic.Int32
	var maxActiveRequests atomic.Int32
	firstRequestStarted := make(chan struct{})
	releaseFirstRequest := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active := activeRequests.Add(1)
		for previous := maxActiveRequests.Load(); active > previous; previous = maxActiveRequests.Load() {
			if maxActiveRequests.CompareAndSwap(previous, active) {
				break
			}
		}
		defer activeRequests.Add(-1)

		requestNumber := requestCount.Add(1)
		if requestNumber == 1 {
			close(firstRequestStarted)
			<-releaseFirstRequest
		}
		_, _ = fmt.Fprintf(w, "vless://test-%d@example.com:443\n", requestNumber)
	}))
	defer server.Close()

	setupFetchHotfixDB(t, linkCount, server.URL)
	SUB_AGG_FETCH_DELAY_MS = "30"

	fetchDone := make(chan struct{})
	go func() {
		fetchAndCache()
		close(fetchDone)
	}()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFirstRequest) }) }
	defer func() {
		release()
		select {
		case <-fetchDone:
		case <-time.After(5 * time.Second):
			t.Error("fetchAndCache goroutine did not exit during test cleanup")
		}
	}()

	select {
	case <-firstRequestStarted:
	case <-time.After(3 * time.Second):
		release()
		t.Fatal("first HTTP request did not start")
	}

	const concurrentCallers = 24
	var callers sync.WaitGroup
	startCallers := make(chan struct{})
	callers.Add(concurrentCallers)
	for i := 0; i < concurrentCallers; i++ {
		go func() {
			defer callers.Done()
			<-startCallers
			fetchAndCache()
		}()
	}
	close(startCallers)
	callers.Wait()
	release()

	select {
	case <-fetchDone:
	case <-time.After(5 * time.Second):
		t.Fatal("fetchAndCache did not finish after releasing the first request")
	}

	if got := requestCount.Load(); got != 2*linkCount {
		t.Errorf("total HTTP requests = %d, want %d (one initial run plus one merged pending run)", got, 2*linkCount)
	}
	if got := maxActiveRequests.Load(); got != 1 {
		t.Errorf("maximum concurrent HTTP requests = %d, want 1", got)
	}

	fetchAndCacheMu.Lock()
	running, pending := fetchAndCacheRunning, fetchAndCachePending
	fetchAndCacheMu.Unlock()
	if running || pending {
		t.Errorf("worker state after completion = running:%t pending:%t, want both false", running, pending)
	}
}
