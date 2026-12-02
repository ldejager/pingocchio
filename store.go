package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS samples(ts INTEGER NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, ok INTEGER NOT NULL, ms REAL, err TEXT);
CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts);
CREATE INDEX IF NOT EXISTS samples_kind_ts ON samples(kind, ts);
CREATE TABLE IF NOT EXISTS rollup_1m(minute INTEGER NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
  n INTEGER, fails INTEGER, slow INTEGER, p50 REAL, p95 REAL, p99 REAL, max REAL, PRIMARY KEY(minute, kind, target));
CREATE INDEX IF NOT EXISTS rollup_kind ON rollup_1m(kind, minute);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, start INTEGER, end INTEGER, class TEXT, reasons TEXT);
CREATE TABLE IF NOT EXISTS events(ts INTEGER, kind TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS gaps(start INTEGER, end INTEGER);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
`

type Sample struct {
	TS     time.Time
	Kind   string
	Target string
	OK     bool
	MS     float64
	Err    string
}

type Store struct {
	db *sql.DB
	ch chan Sample
	// summaryKeep is how long per-minute summaries are kept; zero keeps them forever.
	summaryKeep time.Duration
}

func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema + loadSchema + captureSchema + stallSchema); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	db.Exec("DELETE FROM loadtests WHERE err='running'") // a test interrupted by a restart
	// Columns added since the first release. Each statement fails harmlessly once the column is there.
	db.Exec("ALTER TABLE captures ADD COLUMN opts TEXT")  // what a capture was analysed with, so it can be analysed again
	db.Exec("ALTER TABLE incidents ADD COLUMN mins TEXT") // an incident's minutes counted by cause
	return &Store{db: db, ch: make(chan Sample, 10000)}, nil
}

func (s *Store) Close() { s.db.Close() }

func (s *Store) Add(x Sample) {
	select {
	case s.ch <- x:
	default:
		log.Println("sample buffer full, dropping sample")
	}
}

func (s *Store) writer(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var buf []Sample
	for {
		select {
		case x := <-s.ch:
			buf = append(buf, x)
		case <-t.C:
			if len(buf) > 0 {
				s.flush(buf)
				buf = buf[:0]
			}
		case <-ctx.Done():
			s.flush(buf)
			return
		}
	}
}

func (s *Store) flush(buf []Sample) {
	if len(buf) == 0 {
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("flush: %v", err)
		return
	}
	stmt, err := tx.Prepare("INSERT INTO samples(ts,kind,target,ok,ms,err) VALUES(?,?,?,?,?,?)")
	if err != nil {
		tx.Rollback()
		log.Printf("flush: %v", err)
		return
	}
	for _, x := range buf {
		var e any
		if x.Err != "" {
			e = x.Err
		}
		stmt.Exec(x.TS.UnixMilli(), x.Kind, x.Target, b2i(x.OK), x.MS, e)
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		log.Printf("flush commit: %v", err)
	}
}

func (s *Store) Event(kind, detail string) {
	if _, err := s.db.Exec("INSERT INTO events(ts,kind,detail) VALUES(?,?,?)", time.Now().UnixMilli(), kind, detail); err != nil {
		log.Printf("event: %v", err)
	}
}

func (s *Store) getMeta(key string) string {
	var v string
	s.db.QueryRow("SELECT value FROM meta WHERE key=?", key).Scan(&v)
	return v
}

func (s *Store) setMeta(key, val string) {
	s.db.Exec("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, val)
}

// gapLoop records periods the collector was not running or the machine slept.
func (s *Store) gapLoop(ctx context.Context) {
	var lastTS sql.NullInt64
	s.db.QueryRow("SELECT max(ts) FROM samples").Scan(&lastTS)
	now := time.Now()
	if lastTS.Valid && now.UnixMilli()-lastTS.Int64 > 20000 {
		s.db.Exec("INSERT INTO gaps(start,end) VALUES(?,?)", lastTS.Int64, now.UnixMilli())
	}
	last := now
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case n := <-t.C:
			// Wall clock comparison (Round(0) strips monotonic reading so sleep is visible).
			if n.Round(0).Sub(last.Round(0)) > 20*time.Second {
				s.db.Exec("INSERT INTO gaps(start,end) VALUES(?,?)", last.UnixMilli(), n.UnixMilli())
				log.Printf("not monitored from %s to %s (sleep or stall)", last.Format(time.TimeOnly), n.Format(time.TimeOnly))
			}
			last = n
		}
	}
}

func (s *Store) retentionLoop(ctx context.Context) {
	for {
		cut := time.Now().Add(-7 * 24 * time.Hour).UnixMilli()
		if _, err := s.db.Exec("DELETE FROM samples WHERE ts < ?", cut); err != nil {
			log.Printf("retention: %v", err)
		}
		s.db.Exec("DELETE FROM stalls WHERE ts < ?", time.Now().Add(-35*24*time.Hour).UnixMilli())
		if s.summaryKeep > 0 {
			s.db.Exec("DELETE FROM rollup_1m WHERE minute < ?", time.Now().Add(-s.summaryKeep).UnixMilli())
		}
		if n := s.pruneCaptures(); n > 0 {
			log.Printf("capture: removed %s past the limits; their findings are kept", plural(n, "old capture file"))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
