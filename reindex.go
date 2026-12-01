package main

import (
	"database/sql"
	"flag"
	"fmt"
	"log"
	"strconv"
	"time"
)

// reindexCmd rebuilds rollups and incidents from the raw samples, applying the
// current detection rules to history. Run it with the collector stopped.
func reindexCmd(args []string) {
	fs := flag.NewFlagSet("reindex", flag.ExitOnError)
	db := fs.String("db", defaultDB(), "SQLite database path")
	fromS := fs.String("from", "7d", "how far back to rebuild (raw samples are kept for 7 days)")
	fs.Parse(args)
	st, err := OpenStore(*db)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	var last sql.NullInt64
	st.db.QueryRow("SELECT max(ts) FROM samples").Scan(&last)
	if last.Valid && time.Since(time.UnixMilli(last.Int64)) < 10*time.Second {
		log.Fatal("the collector is still writing to this database; stop it first, then run reindex")
	}
	offline, incidents, err := st.reindex(parseWhen(*fromS, time.Now().Add(-7*24*time.Hour)))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Rebuilt. %s where this computer was offline moved to \"not monitored\"; %s detected.\n",
		plural(offline, "period"), plural(incidents, "incident"))
}

func (s *Store) reindex(from time.Time) (offline, incidents int, err error) {
	start := from.Truncate(time.Minute)
	var first sql.NullInt64
	s.db.QueryRow("SELECT min(ts) FROM samples").Scan(&first)
	if !first.Valid {
		return 0, 0, nil
	}
	if f := time.UnixMilli(first.Int64).Truncate(time.Minute); f.After(start) {
		start = f
	}

	// Samples that failed because this computer had no network are not
	// measurements of the line. Turn each run of them into a gap.
	rows, err := s.db.Query(`SELECT ts FROM samples WHERE ts>=? AND ok=0 AND (err LIKE '%network is unreachable%' OR err LIKE '%network is down%'
		OR (kind='icmp' AND err LIKE '%no route to host%')) ORDER BY ts`, start.UnixMilli())
	if err != nil {
		return 0, 0, err
	}
	var wins [][2]int64
	for rows.Next() {
		var ts int64
		rows.Scan(&ts)
		if n := len(wins); n > 0 && ts-wins[n-1][1] <= 15000 {
			wins[n-1][1] = ts
		} else {
			wins = append(wins, [2]int64{ts, ts})
		}
	}
	rows.Close()
	for _, w := range wins {
		a, b := w[0]-1000, w[1]+1500
		s.db.Exec("DELETE FROM samples WHERE ok=0 AND ts>=? AND ts<=?", a, b)
		s.db.Exec("INSERT INTO gaps(start,end) VALUES(?,?)", a, b)
		s.db.Exec("INSERT INTO events(ts,kind,detail) VALUES(?,?,?)", b, "offline",
			fmt.Sprintf("This computer could not reach its own router from %s to %s. That time is not counted against the line.",
				time.UnixMilli(a).Format("15:04:05"), time.UnixMilli(b).Format("15:04:05")))
	}

	// A connection usually dies a little before the computer notices. Where a
	// run of unanswered router pings leads straight into a not-monitored
	// period, that run belongs to it.
	type gap struct{ id, start int64 }
	var gaps []gap
	if rows, err := s.db.Query("SELECT rowid, start FROM gaps WHERE start>=?", start.UnixMilli()); err == nil {
		for rows.Next() {
			var g gap
			rows.Scan(&g.id, &g.start)
			gaps = append(gaps, g)
		}
		rows.Close()
	}
	for _, g := range gaps {
		newStart, run := g.start, 0
		if back, err := s.db.Query("SELECT ts, ok FROM samples WHERE kind='icmp' AND target='gateway' AND ts<? AND ts>? ORDER BY ts DESC", g.start, g.start-180000); err == nil {
			for back.Next() {
				var ts int64
				var ok int
				back.Scan(&ts, &ok)
				if ok == 1 {
					break
				}
				newStart, run = ts-500, run+1
			}
			back.Close()
		}
		if run >= 3 {
			s.db.Exec("UPDATE gaps SET start=? WHERE rowid=?", newStart, g.id)
			s.db.Exec("DELETE FROM samples WHERE ok=0 AND ts>=? AND ts<=?", newStart, g.start)
		}
	}

	// Nothing recorded inside a not-monitored period is a measurement.
	s.db.Exec("DELETE FROM samples WHERE EXISTS (SELECT 1 FROM gaps WHERE samples.ts>gaps.start AND samples.ts<gaps.end AND gaps.start>=?)", start.UnixMilli())
	s.db.Exec("DELETE FROM stalls WHERE EXISTS (SELECT 1 FROM gaps WHERE stalls.ts>gaps.start AND stalls.ts<gaps.end AND gaps.start>=?)", start.UnixMilli())

	if _, err := s.db.Exec("DELETE FROM incidents WHERE start>=?", start.UnixMilli()); err != nil {
		return 0, 0, err
	}
	end := time.Now().Truncate(time.Minute)
	total := int(end.Sub(start) / time.Minute)
	for i, m := 0, start; m.Before(end); i, m = i+1, m.Add(time.Minute) {
		if err := s.rollupMinute(m, nil, false); err != nil {
			return 0, 0, err
		}
		if i > 0 && i%1440 == 0 {
			fmt.Printf("  %d of %d minutes\n", i, total)
		}
	}
	s.setMeta("rollup_done", strconv.FormatInt(end.UnixMilli(), 10))
	// Incident numbers changed; point saved captures at the incident they overlap.
	s.db.Exec(`UPDATE captures SET incident_id=COALESCE((SELECT id FROM incidents WHERE incidents.start<=captures.end AND incidents.end>=captures.start ORDER BY start LIMIT 1),0) WHERE reason='incident'`)
	if n := s.reanalyzeCaptures(); n > 0 {
		fmt.Printf("  re-analysed %s\n", plural(n, "packet capture"))
	}
	s.db.QueryRow("SELECT count(*) FROM incidents WHERE start>=?", start.UnixMilli()).Scan(&incidents)
	return len(wins), incidents, nil
}
