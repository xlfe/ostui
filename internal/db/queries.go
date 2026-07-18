package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	maxStoredProcessPathLen = 512
	maxStoredProcessArgsLen = 512
	maxStoredProcessCwdLen  = 512

	insertConnectionSQL = `INSERT OR IGNORE INTO connections (time, node, action, protocol, src_ip, src_port, dst_ip, dst_host, dst_port, uid, pid, process, process_args, process_cwd, rule, connection_key)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
)

// InsertConnection inserts a connection event, ignoring duplicates.
func (d *DB) InsertConnection(t, node, action, protocol, srcIP, srcPort, dstIP, dstHost, dstPort, uid, pid, process, processArgs, processCwd, rule string) error {
	row := normalizeConnection(ConnectionRow{
		Time: t, Node: node, Action: action, Protocol: protocol,
		SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP, DstHost: dstHost, DstPort: dstPort,
		UID: uid, PID: pid, Process: process, ProcessArgs: processArgs, ProcessCwd: processCwd, Rule: rule,
	})
	_, err := d.conn.Exec(insertConnectionSQL, connectionInsertArgs(row)...)
	return err
}

// InsertConnections inserts a complete daemon event batch in one transaction.
// If any insert fails, none of the batch is committed.
func (d *DB) InsertConnections(rows []ConnectionRow) error {
	if len(rows) == 0 {
		return nil
	}

	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(insertConnectionSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, row := range rows {
		row = normalizeConnection(row)
		if _, err := stmt.Exec(connectionInsertArgs(row)...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func normalizeConnection(row ConnectionRow) ConnectionRow {
	row.Process = truncateStoredText(row.Process, maxStoredProcessPathLen)
	row.ProcessArgs = truncateStoredText(row.ProcessArgs, maxStoredProcessArgsLen)
	row.ProcessCwd = truncateStoredText(row.ProcessCwd, maxStoredProcessCwdLen)
	return row
}

func connectionInsertArgs(row ConnectionRow) []any {
	key := connectionKey(row.Node, row.Action, row.Protocol, row.SrcIP, row.SrcPort, row.DstIP, row.DstHost, row.DstPort, row.UID, row.PID, row.Process, row.ProcessArgs)
	return []any{
		row.Time, row.Node, row.Action, row.Protocol,
		row.SrcIP, row.SrcPort, row.DstIP, row.DstHost, row.DstPort,
		row.UID, row.PID, row.Process, row.ProcessArgs, row.ProcessCwd, row.Rule, key,
	}
}

func connectionKey(node, action, protocol, srcIP, srcPort, dstIP, dstHost, dstPort, uid, pid, process, processArgs string) string {
	h := sha256.New()
	for _, part := range []string{node, action, protocol, srcIP, srcPort, dstIP, dstHost, dstPort, uid, pid, process, processArgs} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func truncateStoredText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}

// GetConnections returns recent connections, newest first.
func (d *DB) GetConnections(limit int) ([]ConnectionRow, error) {
	rows, err := d.conn.Query(
		`SELECT time, node, action, protocol, src_ip, src_port, dst_ip, dst_host, dst_port, uid, pid, process, process_args, process_cwd, rule
		 FROM connections ORDER BY time DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanConnectionRows(rows)
}

// GetConnectionsSince returns connections at or after cutoff, newest first.
func (d *DB) GetConnectionsSince(cutoff time.Time) ([]ConnectionRow, error) {
	rows, err := d.conn.Query(
		`SELECT time, node, action, protocol, src_ip, src_port, dst_ip, dst_host, dst_port, uid, pid, process, process_args, process_cwd, rule
		 FROM connections WHERE datetime(time) >= datetime(?) ORDER BY datetime(time) DESC, rowid DESC`,
		cutoff.Format(time.RFC3339),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanConnectionRows(rows)
}

func scanConnectionRows(rows *sql.Rows) ([]ConnectionRow, error) {
	var result []ConnectionRow
	for rows.Next() {
		var r ConnectionRow
		if err := rows.Scan(&r.Time, &r.Node, &r.Action, &r.Protocol, &r.SrcIP, &r.SrcPort,
			&r.DstIP, &r.DstHost, &r.DstPort, &r.UID, &r.PID, &r.Process, &r.ProcessArgs, &r.ProcessCwd, &r.Rule); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

type ConnectionRow struct {
	Time, Node, Action, Protocol                     string
	SrcIP, SrcPort, DstIP, DstHost, DstPort          string
	UID, PID, Process, ProcessArgs, ProcessCwd, Rule string
}

// UpsertNode inserts or updates a node record.
func (d *DB) UpsertNode(addr, hostname, daemonVersion, uptime, rules, cons, consDropped, version, status string) error {
	now := time.Now().Format(time.RFC3339)
	_, err := d.conn.Exec(
		`INSERT INTO nodes (addr, hostname, daemon_version, daemon_uptime, daemon_rules, cons, cons_dropped, version, status, last_connection)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(addr) DO UPDATE SET
			hostname=CASE WHEN excluded.hostname = '' THEN nodes.hostname ELSE excluded.hostname END,
			daemon_version=excluded.daemon_version,
			daemon_uptime=excluded.daemon_uptime,
			daemon_rules=excluded.daemon_rules,
			cons=excluded.cons,
			cons_dropped=excluded.cons_dropped,
			version=excluded.version,
			status=excluded.status,
			last_connection=excluded.last_connection`,
		addr, hostname, daemonVersion, uptime, rules, cons, consDropped, version, status, now,
	)
	return err
}

// SetNodeStatus updates the status of a node.
func (d *DB) SetNodeStatus(addr, status string) error {
	_, err := d.conn.Exec(`UPDATE nodes SET status=? WHERE addr=?`, status, addr)
	return err
}

// DeleteNode removes a node and all its rules from the database.
func (d *DB) DeleteNode(addr string) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM rules WHERE node=?`, addr); err != nil {
		return fmt.Errorf("delete rules for node %s: %w", addr, err)
	}
	if _, err := tx.Exec(`DELETE FROM connections WHERE node=?`, addr); err != nil {
		return fmt.Errorf("delete connections for node %s: %w", addr, err)
	}
	if _, err := tx.Exec(`DELETE FROM nodes WHERE addr=?`, addr); err != nil {
		return fmt.Errorf("delete node %s: %w", addr, err)
	}
	return tx.Commit()
}

// GetNodes returns all known nodes.
func (d *DB) GetNodes() ([]NodeRow, error) {
	rows, err := d.conn.Query(`SELECT addr, hostname, daemon_version, daemon_uptime, daemon_rules, cons, cons_dropped, version, status, last_connection FROM nodes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []NodeRow
	for rows.Next() {
		var r NodeRow
		if err := rows.Scan(&r.Addr, &r.Hostname, &r.DaemonVersion, &r.DaemonUptime, &r.DaemonRules, &r.Cons, &r.ConsDropped, &r.Version, &r.Status, &r.LastConnection); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

type NodeRow struct {
	Addr, Hostname, DaemonVersion, DaemonUptime, DaemonRules string
	Cons, ConsDropped, Version, Status, LastConnection       string
}

// InsertRule inserts or replaces a rule for a node.
func (d *DB) InsertRule(node, name, enabled, precedence, action, duration, opType, opSensitive, opOperand, opData, description, nolog, created, source string) error {
	now := time.Now().Format(time.RFC3339)
	_, err := d.conn.Exec(
		`INSERT INTO rules (time, node, name, enabled, precedence, action, duration, operator_type, operator_sensitive, operator_operand, operator_data, description, nolog, created, source)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(node, name) DO UPDATE SET
			time=excluded.time,
			enabled=excluded.enabled,
			precedence=excluded.precedence,
			action=excluded.action,
			duration=excluded.duration,
			operator_type=excluded.operator_type,
			operator_sensitive=excluded.operator_sensitive,
			operator_operand=excluded.operator_operand,
			operator_data=excluded.operator_data,
			description=excluded.description,
			nolog=excluded.nolog,
			source=excluded.source`,
		now, node, name, enabled, precedence, action, duration, opType, opSensitive, opOperand, opData, description, nolog, created, source,
	)
	return err
}

// DeleteRule removes a rule by name and node.
func (d *DB) DeleteRule(name, node string) error {
	_, err := d.conn.Exec(`DELETE FROM rules WHERE name=? AND node=?`, name, node)
	return err
}

// GetRules returns all rules for a node (or all nodes if node is empty).
func (d *DB) GetRules(node string) ([]RuleRow, error) {
	var rows *sql.Rows
	var err error
	if node == "" {
		rows, err = d.conn.Query(`SELECT time, node, name, enabled, precedence, action, duration, operator_type, operator_sensitive, operator_operand, operator_data, description, nolog, created, COALESCE(source,'') FROM rules ORDER BY name`)
	} else {
		rows, err = d.conn.Query(`SELECT time, node, name, enabled, precedence, action, duration, operator_type, operator_sensitive, operator_operand, operator_data, description, nolog, created, COALESCE(source,'') FROM rules WHERE node=? ORDER BY name`, node)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []RuleRow
	for rows.Next() {
		var r RuleRow
		if err := rows.Scan(&r.Time, &r.Node, &r.Name, &r.Enabled, &r.Precedence, &r.Action, &r.Duration, &r.OpType, &r.OpSensitive, &r.OpOperand, &r.OpData, &r.Description, &r.Nolog, &r.Created, &r.Source); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

type RuleRow struct {
	Time, Node, Name, Enabled, Precedence, Action, Duration string
	OpType, OpSensitive, OpOperand, OpData                  string
	Description, Nolog, Created, Source                     string
}

// ReplaceDaemonRules replaces non-user rules for a node with the daemon's
// current rule set. User-authored local rules are preserved.
func (d *DB) ReplaceDaemonRules(node string, rules []RuleRow) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM rules WHERE node=? AND COALESCE(source, '') != 'user'`, node); err != nil {
		return fmt.Errorf("delete daemon rules for node %s: %w", node, err)
	}
	if len(rules) == 0 {
		return tx.Commit()
	}

	stmt, err := tx.Prepare(
		`INSERT INTO rules (time, node, name, enabled, precedence, action, duration, operator_type, operator_sensitive, operator_operand, operator_data, description, nolog, created, source)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(node, name) DO UPDATE SET
			time=excluded.time,
			enabled=excluded.enabled,
			precedence=excluded.precedence,
			action=excluded.action,
			duration=excluded.duration,
			operator_type=excluded.operator_type,
			operator_sensitive=excluded.operator_sensitive,
			operator_operand=excluded.operator_operand,
			operator_data=excluded.operator_data,
			description=excluded.description,
			nolog=excluded.nolog,
			source=CASE WHEN rules.source='user' THEN rules.source ELSE excluded.source END`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	now := time.Now().Format(time.RFC3339)
	for _, r := range rules {
		created := r.Created
		if created == "" {
			created = now
		}
		if _, err := stmt.Exec(now, node, r.Name, r.Enabled, r.Precedence, r.Action, r.Duration, r.OpType, r.OpSensitive, r.OpOperand, r.OpData, r.Description, r.Nolog, created, "system"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// InsertAlert inserts an alert record.
func (d *DB) InsertAlert(node, alertType, action, priority, what, body string) error {
	now := time.Now().Format(time.RFC3339)
	_, err := d.conn.Exec(
		`INSERT INTO alerts (time, node, type, action, priority, what, body, status) VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
		now, node, alertType, action, priority, what, body,
	)
	return err
}

// GetAlerts returns recent alerts.
func (d *DB) GetAlerts(limit int) ([]AlertRow, error) {
	rows, err := d.conn.Query(`SELECT time, node, type, action, priority, what, body, status FROM alerts ORDER BY rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []AlertRow
	for rows.Next() {
		var r AlertRow
		if err := rows.Scan(&r.Time, &r.Node, &r.Type, &r.Action, &r.Priority, &r.What, &r.Body, &r.Status); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

type AlertRow struct {
	Time, Node, Type, Action, Priority, What, Body string
	Status                                         int
}

// UpsertStats batch upserts hit counts for a stats table (hosts, procs, addrs, ports, users).
func (d *DB) UpsertStats(table string, data map[string]uint64) error {
	if len(data) == 0 {
		return nil
	}
	// Validate table name (prevent SQL injection).
	switch table {
	case "hosts", "procs", "addrs", "ports", "users":
	default:
		return fmt.Errorf("invalid stats table: %s", table)
	}

	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(fmt.Sprintf(`INSERT INTO %s (what, hits) VALUES (?, ?) ON CONFLICT(what) DO UPDATE SET hits=excluded.hits`, table))
	if err != nil {
		return err
	}
	defer stmt.Close()

	for what, hits := range data {
		if _, err := stmt.Exec(what, hits); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetTopStats returns the top-N entries from a stats table ordered by hits descending.
func (d *DB) GetTopStats(table string, limit int) ([]StatsRow, error) {
	switch table {
	case "hosts", "procs", "addrs", "ports", "users":
	default:
		return nil, fmt.Errorf("invalid stats table: %s", table)
	}

	rows, err := d.conn.Query(fmt.Sprintf(`SELECT what, hits FROM %s ORDER BY hits DESC LIMIT ?`, table), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []StatsRow
	for rows.Next() {
		var r StatsRow
		if err := rows.Scan(&r.What, &r.Hits); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

type StatsRow struct {
	What string
	Hits int64
}

// PurgeConnections deletes connections older than the given duration.
func (d *DB) PurgeConnections(olderThan time.Duration) (int64, error) {
	cutoff := time.Now().Add(-olderThan).Format(time.RFC3339)
	res, err := d.conn.Exec(`DELETE FROM connections WHERE time < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeAlerts deletes alerts older than the given duration.
func (d *DB) PurgeAlerts(olderThan time.Duration) (int64, error) {
	cutoff := time.Now().Add(-olderThan).Format(time.RFC3339)
	res, err := d.conn.Exec(`DELETE FROM alerts WHERE time < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LimitConnections keeps only the newest max connection rows.
func (d *DB) LimitConnections(max int) (int64, error) {
	if max <= 0 {
		return 0, nil
	}
	res, err := d.conn.Exec(
		`DELETE FROM connections
		 WHERE rowid IN (
			SELECT rowid FROM connections ORDER BY time DESC, rowid DESC LIMIT -1 OFFSET ?
		 )`,
		max,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LimitAlerts keeps only the newest max alert rows.
func (d *DB) LimitAlerts(max int) (int64, error) {
	if max <= 0 {
		return 0, nil
	}
	res, err := d.conn.Exec(
		`DELETE FROM alerts
		 WHERE rowid IN (
			SELECT rowid FROM alerts ORDER BY rowid DESC LIMIT -1 OFFSET ?
		 )`,
		max,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteTemporaryRules removes rules with runtime-only durations from the
// local cache. Permanent rules use duration "always".
func (d *DB) DeleteTemporaryRules() (int64, error) {
	res, err := d.conn.Exec(`DELETE FROM rules WHERE duration != 'always'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Compact reclaims free SQLite pages after large cleanup operations.
func (d *DB) Compact() error {
	if _, err := d.conn.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return err
	}
	if _, err := d.conn.Exec(`VACUUM`); err != nil {
		return err
	}
	_, err := d.conn.Exec(`PRAGMA optimize`)
	return err
}

// Maintain applies retention and row-count limits. It optionally compacts the
// database when rows were removed, which can be expensive on large databases.
func (d *DB) Maintain(historyDays, maxConnections, maxAlerts int, compact bool) (int64, error) {
	var deleted int64
	if historyDays > 0 {
		retention := time.Duration(historyDays) * 24 * time.Hour
		n, err := d.PurgeConnections(retention)
		if err != nil {
			return deleted, err
		}
		deleted += n
		n, err = d.PurgeAlerts(retention)
		if err != nil {
			return deleted, err
		}
		deleted += n
	}
	n, err := d.LimitConnections(maxConnections)
	if err != nil {
		return deleted, err
	}
	deleted += n
	n, err = d.LimitAlerts(maxAlerts)
	if err != nil {
		return deleted, err
	}
	deleted += n
	if compact && deleted > 0 {
		if err := d.Compact(); err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

// UpdateRuleEnabled sets the enabled field of a rule.
func (d *DB) UpdateRuleEnabled(name, node, enabled string) error {
	_, err := d.conn.Exec(`UPDATE rules SET enabled=? WHERE name=? AND node=?`, enabled, name, node)
	return err
}

// BulkInsertRules inserts multiple rules in a transaction.
func (d *DB) BulkInsertRules(node string, rules []RuleRow) error {
	if len(rules) == 0 {
		return nil
	}
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(
		`INSERT OR REPLACE INTO rules (time, node, name, enabled, precedence, action, duration, operator_type, operator_sensitive, operator_operand, operator_data, description, nolog, created, source)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	now := time.Now().Format(time.RFC3339)
	for _, r := range rules {
		created := r.Created
		if created == "" {
			created = now
		}
		if _, err := stmt.Exec(now, node, r.Name, r.Enabled, r.Precedence, r.Action, r.Duration, r.OpType, r.OpSensitive, r.OpOperand, r.OpData, r.Description, r.Nolog, created, "system"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// FormatArgs joins string slices for storage.
func FormatArgs(args []string) string {
	return strings.Join(args, " ")
}
