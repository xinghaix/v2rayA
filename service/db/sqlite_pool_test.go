package db

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/v2rayA/v2rayA/conf"
)

func TestSQLitePoolBoundsAndIdleClose(t *testing.T) {
	origConfig := conf.GetEnvironmentConfig().Config
	t.Cleanup(func() {
		_ = Close()
		conf.GetEnvironmentConfig().Config = origConfig
	})

	_ = Close()
	conf.GetEnvironmentConfig().Config = t.TempDir()
	if err := Open(); err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	sqldb := GetDB()
	if got := sqldb.Stats().MaxOpenConnections; got != sqliteMaxOpenConns {
		t.Fatalf("MaxOpenConnections = %d, want %d", got, sqliteMaxOpenConns)
	}

	// Verify concurrent reads and writes complete cleanly under the 2-conn cap.
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 4; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if err := Set("system", fmt.Sprintf("pool_test_%d_%d", i, j), j); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				var v int
				_ = Get("system", "pool_test_0_0", &v)
				if open := sqldb.Stats().OpenConnections; open > sqliteMaxOpenConns {
					errCh <- fmt.Errorf("OpenConnections = %d, exceeded cap %d", open, sqliteMaxOpenConns)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Shorten idle timeout to confirm idle connections close automatically and reopen cleanly.
	sqldb.SetConnMaxIdleTime(50 * time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sqldb.Stats().OpenConnections == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if open := sqldb.Stats().OpenConnections; open != 0 {
		t.Fatalf("OpenConnections after idle expiry = %d, want 0", open)
	}

	var val int
	if err := Get("system", "pool_test_0_0", &val); err != nil {
		t.Fatalf("Get() after idle close failed: %v", err)
	}
	if val != 0 {
		t.Fatalf("Get() value = %d, want 0", val)
	}
}
