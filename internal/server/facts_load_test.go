package server

import (
	"context"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// TestLoadScanFacts times migration 0012 and reading the stored results after it on a database of the previous schema with the fleet of
// TestLoadReadAPI, with the memory and the disk they need, and the ingest of that fleet before and after them. It does
// not run unless asked: it is a measurement.
//
//	VMSCTL_LOAD_HOSTS=2000 VMSCTL_LOAD_SCANS=30 go test ./internal/server -run TestLoadScanFacts -v -timeout 60m
func TestLoadScanFacts(t *testing.T) {
	if os.Getenv("VMSCTL_LOAD_HOSTS") == "" {
		t.Skip("set VMSCTL_LOAD_HOSTS to measure")
	}
	hosts, scans := loadSize(t)
	t.Log("schema 11:")
	_, store := loadFleet(t, hosts, scans, lastVersionWithoutScanFacts)
	ctx := context.Background()
	var path string
	if err := store.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil {
		t.Fatal(err)
	}
	fileSize := func(p string) int64 {
		if fi, err := os.Stat(p); err == nil {
			return fi.Size()
		}
		return 0
	}
	if _, err := store.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	size := fileSize(path)
	runtime.GC()
	var heap, wal atomic.Int64
	done := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			heap.Store(max(heap.Load(), int64(m.HeapInuse)))
			wal.Store(max(wal.Load(), fileSize(path+"-wal")))
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	begin := time.Now()
	if err := store.migrateTo(ctx, 0); err != nil {
		t.Fatal(err)
	}
	tables := time.Since(begin)
	begin = time.Now()
	if err := store.fillFacts(ctx, func(int) {}, noPanic(t)); err != nil {
		t.Fatal(err)
	}
	filled := time.Since(begin)
	close(done)
	<-watched
	t.Logf("%d scans (%d MiB): migration 0012 took %s, reading the results %s; the file grew by %d MiB, the write-ahead log reached %d MiB, the heap in use %d MiB",
		count(t, store, `SELECT count(*) FROM scans`), size>>20, tables.Round(time.Millisecond), filled.Round(time.Millisecond), (fileSize(path)-size)>>20, wal.Load()>>20, heap.Load()>>20)
	if n := count(t, store, `SELECT (SELECT count(*) FROM scan_facts_todo) + (SELECT count(*) FROM scans WHERE id NOT IN (SELECT scan_row FROM scan_profiles))`); n != 0 {
		t.Errorf("%d scans have no facts", n)
	}
	t.Log("with the facts:")
	loadFleet(t, hosts, scans, 0)
}
