package db

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

const (
	sqliteMaxOpenConns    = 2
	sqliteMaxIdleConns    = 1
	sqliteConnMaxIdleTime = 2 * time.Minute
)

var (
	onceDB   sync.Once
	sqlDB    *sql.DB
	dbPath   string
	readOnly bool
	IsNewDB  bool // true if the database was just created (no pre-existing file)

	invalidationMu    sync.Mutex
	invalidationHooks atomic.Pointer[[]func(bucket, key string)]
)

// RegisterInvalidationHook registers a callback invoked whenever system_config
// is mutated or the database is closed. Empty bucket means full invalidation.
func RegisterInvalidationHook(fn func(bucket, key string)) {
	if fn == nil {
		return
	}
	invalidationMu.Lock()
	defer invalidationMu.Unlock()
	var next []func(bucket, key string)
	if cur := invalidationHooks.Load(); cur != nil {
		next = append(next, (*cur)...)
	}
	next = append(next, fn)
	invalidationHooks.Store(&next)
}

func notifyInvalidation(bucket, key string) {
	hooks := invalidationHooks.Load()
	if hooks == nil {
		return
	}
	for _, fn := range *hooks {
		fn(bucket, key)
	}
}

// ErrNeedMigration is returned when an old BoltDB database is detected,
// indicating that migration to SQLite is required before normal operation.
var ErrNeedMigration = errors.New("bolt.db exists, migration required")

func sqliteDSN(path string) string {
	if sqliteDriverName == "sqlite" {
		return path + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-2000)&_pragma=temp_store(MEMORY)&_pragma=journal_size_limit(4194304)"
	}
	return path + "?_busy_timeout=5000&_foreign_keys=1&_synchronous=NORMAL&_cache_size=-2000&_temp_store=MEMORY&_journal_size_limit=4194304"
}

func validateSQLiteDriver() error {
	if sqliteDriverName == "" {
		return errors.New("mips/loong64 build requires CGO_ENABLED=1 to enable sqlite driver")
	}
	return nil
}

// SetReadOnly sets the database to read-only mode.
// In read-only mode, a temporary copy of the database is created.
func SetReadOnly() {
	readOnly = true
}

// initDB opens or creates the SQLite database with WAL mode
func initDB() {
	confPath := conf.GetEnvironmentConfig().Config
	dbPath = filepath.Join(confPath, "v2raya.db")

	if readOnly {
		// For read-only mode, create a temporary copy
		f, err := os.CreateTemp(os.TempDir(), "v2raya_tmp_sqlite_*.db")
		if err != nil {
			panic(err)
		}
		newPath := f.Name()
		f.Close()

		// Copy existing database if it exists
		if _, err := os.Stat(dbPath); err == nil {
			input, err := os.ReadFile(dbPath)
			if err != nil {
				panic(err)
			}
			if err := os.WriteFile(newPath, input, 0600); err != nil {
				panic(err)
			}
		}
		dbPath = newPath
	}

	var err error
	if err = validateSQLiteDriver(); err != nil {
		log.Fatal("SQLite driver is unavailable: %v", err)
	}
	sqlDB, err = sql.Open(sqliteDriverName, sqliteDSN(dbPath))
	if err != nil {
		log.Fatal("sql.Open: %v", err)
	}
	// Cap open connections to 2 (1 writer + 1 concurrent WAL reader) and keep at
	// most 1 idle connection for 2 minutes so pure-Go modernc.org/sqlite does
	// not accumulate per-connection page caches and emulated C-heap mmap arenas
	// during Dashboard request bursts, and releases them promptly when idle.
	sqlDB.SetMaxOpenConns(sqliteMaxOpenConns)
	sqlDB.SetMaxIdleConns(sqliteMaxIdleConns)
	sqlDB.SetConnMaxIdleTime(sqliteConnMaxIdleTime)

	// Configure PRAGMAs for WAL mode and performance
	pragmas := []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA cache_size=-2000",
		"PRAGMA temp_store=MEMORY",
		"PRAGMA journal_size_limit=4194304",
	}
	for _, p := range pragmas {
		if _, err := sqlDB.Exec(p); err != nil {
			log.Fatal("Failed to set PRAGMA %s: %v", p, err)
		}
	}

	// Initialize schema
	if err := InitSchema(sqlDB); err != nil {
		log.Fatal("InitSchema: %v", err)
	}

	// Apply incremental schema migrations for existing databases
	if err := MigrateSchema(sqlDB); err != nil {
		log.Fatal("MigrateSchema: %v", err)
	}
}

// GetDB returns the singleton SQLite database connection
func GetDB() *sql.DB {
	onceDB.Do(initDB)
	return sqlDB
}

// DBPath returns the path to the SQLite database file
func DBPath() string {
	onceDB.Do(initDB)
	return dbPath
}

// Open initializes the database connection.
// It first checks if an old BoltDB database (bolt.db) exists.
// If bolt.db exists, it returns ErrNeedMigration to signal that
// migration is required before SQLite can be used.
// Otherwise, it creates/opens the SQLite database and initializes the schema.
func Open() error {
	confPath := conf.GetEnvironmentConfig().Config
	boltPath := filepath.Join(confPath, "bolt.db")
	sqlitePath := filepath.Join(confPath, "v2raya.db")

	// Check if old BoltDB database exists
	if _, err := os.Stat(boltPath); err == nil {
		// bolt.db exists — migration is required
		// Do NOT create or initialize SQLite at this point
		return ErrNeedMigration
	}

	// bolt.db does not exist, proceed with normal SQLite initialization
	// Check if SQLite already exists before creating it
	if _, err := os.Stat(sqlitePath); os.IsNotExist(err) {
		// Database file does not exist — this is a fresh install
		IsNewDB = true
		// Create an empty file so sql.Open does not fail
		f, err := os.Create(sqlitePath)
		if err != nil {
			return fmt.Errorf("failed to create SQLite database file: %w", err)
		}
		f.Close()
	} else {
		// Database file already exists — this is a restart
		IsNewDB = false
	}

	GetDB()
	return nil
}

// Close closes the SQLite database connection
func Close() error {
	if sqlDB == nil {
		notifyInvalidation("", "")
		return nil
	}
	_, _ = sqlDB.Exec("PRAGMA wal_checkpoint(PASSIVE)")
	err := sqlDB.Close()
	// a later GetDB opens afresh instead of handing out the closed handle
	sqlDB = nil
	onceDB = sync.Once{}
	notifyInvalidation("", "")
	return err
}

// ReadModifyWrite executes a function within a read-write transaction.
// If the function returns an error, the transaction is rolled back.
// Otherwise, the transaction is committed.
func ReadModifyWrite(fn func(tx *sql.Tx) error) error {
	db := GetDB()
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}

	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()

	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	notifyInvalidation("", "")
	return nil
}
