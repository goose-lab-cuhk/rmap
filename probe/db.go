package probe

// Adapted from `nmap++ v3/probe/db.go`. proberunner's needs are
// essentially identical: record every probe sent, attribute late ICMP
// responses that arrive after the per-probe wait timeout, then generate
// a corrected wide CSV at the end of the campaign.

import (
	"database/sql"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// ProbeDB is the SQLite store of probe metadata, used for late-ICMP
// attribution and final-CSV generation.
type ProbeDB struct {
	db        *sql.DB
	mu        sync.Mutex       // serialises append-to-batch
	batch     []probeRecord    // buffered INSERTs
	lateBatch []lateICMPRecord // buffered UPDATEs
	stopCh    chan struct{}
}

type probeRecord struct {
	dstIP     string
	label     string
	probeName string
	srcPort   int
	ipid      int
	result    string
	sendTime  float64
}

type lateICMPRecord struct {
	dstIP   string
	srcPort int
	ipid    int
	icmpStr string
	srcStr  string
}

// OpenProbeDB creates (or re-creates) the SQLite database and schema.
// Existing files at the path are removed first so each campaign starts
// from a clean slate; the streaming CSV is the always-available record.
func OpenProbeDB(path string) (*ProbeDB, error) {
	_ = os.Remove(path)
	_ = os.Remove(path + "-journal")
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA busy_timeout=5000",
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, err
		}
	}

	schema := `
CREATE TABLE IF NOT EXISTS probe_results (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dst_ip      TEXT    NOT NULL,
    label       TEXT    NOT NULL,
    probe_name  TEXT    NOT NULL,
    src_port    INTEGER NOT NULL,
    ipid        INTEGER NOT NULL,
    result      TEXT    NOT NULL,
    send_time   REAL    NOT NULL,
    late_icmp   TEXT    NOT NULL DEFAULT '',
    late_src    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_dst_probe ON probe_results(dst_ip, probe_name);
CREATE INDEX IF NOT EXISTS idx_dst_port  ON probe_results(dst_ip, src_port);
CREATE INDEX IF NOT EXISTS idx_dst_ipid  ON probe_results(dst_ip, ipid);
`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	return &ProbeDB{db: db}, nil
}

// StartBatchWriter runs a background flush loop. Batching INSERTs and
// late-ICMP UPDATEs into one transaction every flushInterval is what
// makes the DB scale to thousands of probes/sec.
func (p *ProbeDB) StartBatchWriter(flushInterval time.Duration) {
	if p == nil {
		return
	}
	p.stopCh = make(chan struct{})
	go func() {
		ticker := time.NewTicker(flushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				p.flushBatch()
			case <-p.stopCh:
				return
			}
		}
	}()
}

// Close flushes any pending batch and shuts down the connection.
func (p *ProbeDB) Close() error {
	if p == nil || p.db == nil {
		return nil
	}
	if p.stopCh != nil {
		close(p.stopCh)
	}
	p.flushBatch()
	return p.db.Close()
}

// FlushNow forces an immediate flush. Used between phases (e.g. before
// the late-ICMP wait window starts).
func (p *ProbeDB) FlushNow() {
	if p == nil {
		return
	}
	p.flushBatch()
}

// flushBatch is the SOLE goroutine that writes to SQLite. INSERTs and
// late-ICMP UPDATEs both ride one transaction, eliminating SQLITE_BUSY.
func (p *ProbeDB) flushBatch() {
	p.mu.Lock()
	if len(p.batch) == 0 && len(p.lateBatch) == 0 {
		p.mu.Unlock()
		return
	}
	inserts := p.batch
	p.batch = make([]probeRecord, 0, cap(inserts))
	updates := p.lateBatch
	p.lateBatch = make([]lateICMPRecord, 0, cap(updates))
	p.mu.Unlock()

	tx, err := p.db.Begin()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] flushBatch BEGIN: %v\n", err)
		return
	}

	if len(inserts) > 0 {
		stmt, err := tx.Prepare(
			`INSERT INTO probe_results
			 (dst_ip, label, probe_name, src_port, ipid, result, send_time)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] flushBatch PREPARE: %v\n", err)
			tx.Rollback()
			return
		}
		for _, r := range inserts {
			if _, err := stmt.Exec(r.dstIP, r.label, r.probeName, r.srcPort, r.ipid, r.result, r.sendTime); err != nil {
				fmt.Fprintf(os.Stderr, "[!] flushBatch INSERT: %v\n", err)
			}
		}
		stmt.Close()
	}

	for _, lr := range updates {
		// Try matching by (dst_ip, src_port, ipid). Most probes are
		// non-fragmented so the quoted ICMP carries the original TCP
		// header and we know src_port directly; the ipid disambiguates
		// when the rotating port allocator has reused src_port across two
		// TIMEOUT probes to the same target (without it the oldest such row
		// would be upgraded, not the one the ICMP actually belongs to).
		res, err := tx.Exec(
			`UPDATE probe_results SET late_icmp=?, late_src=?
			 WHERE id = (
			   SELECT id FROM probe_results
			   WHERE dst_ip=? AND src_port=? AND ipid=? AND result='TIMEOUT' AND late_icmp=''
			   ORDER BY id LIMIT 1
			 )`,
			lr.icmpStr, lr.srcStr, lr.dstIP, lr.srcPort, lr.ipid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] flushBatch UPDATE port: %v\n", err)
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			continue
		}
		// Fallback: match by (dst_ip, ipid) alone. Used when the late ICMP
		// quoted a non-first fragment and the ipid registry had expired
		// (src_port unknown, passed as 0), or when the resolved port was
		// stale and didn't match the recorded row.
		if _, err := tx.Exec(
			`UPDATE probe_results SET late_icmp=?, late_src=?
			 WHERE id = (
			   SELECT id FROM probe_results
			   WHERE dst_ip=? AND ipid=? AND result='TIMEOUT' AND late_icmp=''
			   ORDER BY id LIMIT 1
			 )`,
			lr.icmpStr, lr.srcStr, lr.dstIP, lr.ipid); err != nil {
			fmt.Fprintf(os.Stderr, "[!] flushBatch UPDATE ipid: %v\n", err)
		}
	}

	if err := tx.Commit(); err != nil {
		fmt.Fprintf(os.Stderr, "[!] flushBatch COMMIT: %v\n", err)
	}
}

// RecordProbe queues one probe result. Called by the engine after each
// probe's WaitResp returns. Cheap: only holds the mutex long enough to
// append to a slice.
func (p *ProbeDB) RecordProbe(dstIP [4]byte, label, probeName string, srcPort, ipid uint16, result string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.batch = append(p.batch, probeRecord{
		dstIP:     net.IP(dstIP[:]).String(),
		label:     label,
		probeName: probeName,
		srcPort:   int(srcPort),
		ipid:      int(ipid),
		result:    result,
		sendTime:  float64(time.Now().UnixNano()) / 1e9,
	})
	p.mu.Unlock()
}

// UpdateLateICMP queues a late-ICMP UPDATE. Called by handleICMP from
// the listener goroutine when an ICMP response arrives for a probe
// whose WaitResp has already returned TIMEOUT.
func (p *ProbeDB) UpdateLateICMP(dstIP [4]byte, srcPort, ipid uint16, icmpType, icmpCode uint8, outerSrc [4]byte) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.lateBatch = append(p.lateBatch, lateICMPRecord{
		dstIP:   net.IP(dstIP[:]).String(),
		srcPort: int(srcPort),
		ipid:    int(ipid),
		icmpStr: fmt.Sprintf("ICMP:%d/%d", icmpType, icmpCode),
		srcStr:  net.IP(outerSrc[:]).String(),
	})
	p.mu.Unlock()
}

// GenerateFinalCSV writes the corrected CSV — TIMEOUTs that received
// a late ICMP are replaced with the ICMP result (suffixed with the
// router IP in brackets). The column order matches probeNames.
func (p *ProbeDB) GenerateFinalCSV(outPath string, probeNames []string) error {
	if p == nil {
		return fmt.Errorf("no probe DB")
	}
	colIdx := make(map[string]int, len(probeNames))
	for i, name := range probeNames {
		colIdx[name] = i
	}

	rows, err := p.db.Query(
		`SELECT dst_ip, label, probe_name, result, late_icmp, late_src
		 FROM probe_results ORDER BY dst_ip, id`)
	if err != nil {
		return fmt.Errorf("query probe_results: %w", err)
	}
	defer rows.Close()

	// One cell holds every SAMPLE of that probe, joined with '|'. With
	// -samples 1 (the default) that is a single value and the output is
	// byte-identical to before. Rows arrive ORDER BY dst_ip, id and each
	// sample was inserted in send order, so the samples stay ordered without
	// a sample column — and each has its own (src_port, ipid), so the
	// late-ICMP UPDATE still resolves to the exact sample it belongs to.
	type targetRow struct {
		ip      string
		label   string
		results [][]string
	}
	targets := make(map[string]*targetRow)
	var order []string

	for rows.Next() {
		var ip, label, probeName, result, lateICMP, lateSrc string
		if err := rows.Scan(&ip, &label, &probeName, &result, &lateICMP, &lateSrc); err != nil {
			continue
		}
		tr, ok := targets[ip]
		if !ok {
			tr = &targetRow{ip: ip, label: label, results: make([][]string, len(probeNames))}
			targets[ip] = tr
			order = append(order, ip)
		}
		idx, ok := colIdx[probeName]
		if !ok {
			continue
		}
		v := result
		if lateICMP != "" {
			v = lateICMP
			if lateSrc != "" {
				v = lateICMP + "[" + lateSrc + "]"
			}
		}
		tr.results[idx] = append(tr.results[idx], v)
	}

	f, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("create %s: %w", outPath, err)
	}
	defer f.Close()

	var hdr strings.Builder
	hdr.WriteString("ip,label")
	for _, name := range probeNames {
		hdr.WriteByte(',')
		hdr.WriteString(name)
	}
	fmt.Fprintln(f, hdr.String())

	var lateCount int
	for _, ip := range order {
		tr := targets[ip]
		var line strings.Builder
		line.WriteString(tr.ip)
		line.WriteByte(',')
		line.WriteString(tr.label)
		for _, samples := range tr.results {
			// '|' is safe as the sample separator: a response is a flag label
			// ("RST-ACK"), "TIMEOUT", or "ICMP:t/c[src]" — none can contain it.
			r := strings.Join(samples, "|")
			line.WriteByte(',')
			line.WriteString(r)
			for _, s := range samples {
				if strings.HasPrefix(s, "ICMP:") && strings.Contains(s, "[") {
					lateCount++
				}
			}
		}
		fmt.Fprintln(f, line.String())
	}
	fmt.Fprintf(os.Stderr, "[*] final CSV: %s (%d targets, %d late-ICMP upgrades)\n",
		outPath, len(order), lateCount)
	return nil
}

// Stats returns (total rows, late-icmp-updated rows).
func (p *ProbeDB) Stats() (total, late int) {
	if p == nil {
		return 0, 0
	}
	_ = p.db.QueryRow(`SELECT COUNT(*) FROM probe_results`).Scan(&total)
	_ = p.db.QueryRow(`SELECT COUNT(*) FROM probe_results WHERE late_icmp != ''`).Scan(&late)
	return
}
