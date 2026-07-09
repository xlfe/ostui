package db

import (
	"database/sql"
	"fmt"
	"log"

	_ "modernc.org/sqlite"
)

const schemaVersion = 3

type DB struct {
	conn *sql.DB
}

func Open(path string) (*DB, error) {
	dsn := path + "?_journal_mode=wal&_busy_timeout=5000&_synchronous=normal"
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	conn.SetMaxOpenConns(1)

	d := &DB{conn: conn}
	if err := d.createTables(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("create tables: %w", err)
	}
	return d, nil
}

func (d *DB) Close() error {
	return d.conn.Close()
}

func (d *DB) Conn() *sql.DB {
	return d.conn
}

func (d *DB) createTables() error {
	stmts := []string{
		createConnectionsTableSQL("connections", true),

		`CREATE TABLE IF NOT EXISTS nodes (
			addr TEXT PRIMARY KEY,
			hostname TEXT,
			daemon_version TEXT,
			daemon_uptime TEXT,
			daemon_rules TEXT,
			cons TEXT,
			cons_dropped TEXT,
			version TEXT,
			status TEXT,
			last_connection TEXT
		)`,

		`CREATE TABLE IF NOT EXISTS rules (
			time TEXT,
			node TEXT,
			name TEXT,
			enabled TEXT,
			precedence TEXT,
			action TEXT,
			duration TEXT,
			operator_type TEXT,
			operator_sensitive TEXT,
			operator_operand TEXT,
			operator_data TEXT,
			description TEXT,
			nolog TEXT,
			created TEXT,
			UNIQUE(node, name)
		)`,
		`CREATE INDEX IF NOT EXISTS rules_index ON rules (time)`,

		`CREATE TABLE IF NOT EXISTS alerts (
			time TEXT,
			node TEXT,
			type TEXT,
			action TEXT,
			priority TEXT,
			what TEXT,
			body TEXT,
			status INT
		)`,

		`CREATE TABLE IF NOT EXISTS hosts (what TEXT PRIMARY KEY, hits INTEGER)`,
		`CREATE TABLE IF NOT EXISTS procs (what TEXT PRIMARY KEY, hits INTEGER)`,
		`CREATE TABLE IF NOT EXISTS addrs (what TEXT PRIMARY KEY, hits INTEGER)`,
		`CREATE TABLE IF NOT EXISTS ports (what TEXT PRIMARY KEY, hits INTEGER)`,
		`CREATE TABLE IF NOT EXISTS users (what TEXT PRIMARY KEY, hits INTEGER)`,
	}

	for _, s := range stmts {
		if _, err := d.conn.Exec(s); err != nil {
			log.Printf("db schema error: %s: %v", s[:40], err)
			return err
		}
	}

	// Migrations for existing databases.
	migrations := []string{
		`ALTER TABLE rules ADD COLUMN source TEXT DEFAULT ''`,
	}
	for _, m := range migrations {
		d.conn.Exec(m) // ignore "duplicate column" errors
	}

	if err := d.migrateConnectionsSchema(); err != nil {
		return err
	}
	if err := d.createConnectionIndexes(); err != nil {
		return err
	}

	return nil
}

func createConnectionsTableSQL(name string, ifNotExists bool) string {
	exists := ""
	if ifNotExists {
		exists = "IF NOT EXISTS "
	}
	return fmt.Sprintf(`CREATE TABLE %s%s (
		time TEXT,
		node TEXT,
		action TEXT,
		protocol TEXT,
		src_ip TEXT,
		src_port TEXT,
		dst_ip TEXT,
		dst_host TEXT,
		dst_port TEXT,
		uid TEXT,
		pid TEXT,
		process TEXT,
		process_args TEXT,
		process_cwd TEXT,
		rule TEXT,
		connection_key TEXT
	)`, exists, name)
}

func (d *DB) createConnectionIndexes() error {
	stmts := []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS connection_key_index ON connections (connection_key)`,
		`CREATE INDEX IF NOT EXISTS time_index ON connections (time)`,
		`CREATE INDEX IF NOT EXISTS action_index ON connections (action)`,
		`CREATE INDEX IF NOT EXISTS protocol_index ON connections (protocol)`,
		`CREATE INDEX IF NOT EXISTS dst_host_index ON connections (dst_host)`,
		`CREATE INDEX IF NOT EXISTS process_index ON connections (process)`,
		`CREATE INDEX IF NOT EXISTS dst_ip_index ON connections (dst_ip)`,
		`CREATE INDEX IF NOT EXISTS dst_port_index ON connections (dst_port)`,
		`CREATE INDEX IF NOT EXISTS rule_index ON connections (rule)`,
		`CREATE INDEX IF NOT EXISTS node_index ON connections (node)`,
	}
	for _, s := range stmts {
		if _, err := d.conn.Exec(s); err != nil {
			return err
		}
	}
	_, err := d.conn.Exec(`DROP INDEX IF EXISTS details_query_index`)
	return err
}

func (d *DB) migrateConnectionsSchema() error {
	hasKey, err := d.hasColumn("connections", "connection_key")
	if err != nil {
		return err
	}
	if hasKey {
		_, err := d.conn.Exec(`DROP INDEX IF EXISTS details_query_index`)
		return err
	}

	log.Printf("migrating connections table to compact schema")
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DROP TABLE IF EXISTS connections_new`); err != nil {
		return err
	}
	if _, err := tx.Exec(createConnectionsTableSQL("connections_new", false)); err != nil {
		return err
	}

	rows, err := tx.Query(
		`SELECT time, node, action, protocol, src_ip, src_port, dst_ip, dst_host, dst_port, uid, pid, process, process_args, process_cwd, rule
		 FROM connections ORDER BY time DESC, rowid DESC`)
	if err != nil {
		return err
	}
	defer rows.Close()

	stmt, err := tx.Prepare(
		`INSERT OR IGNORE INTO connections_new (time, node, action, protocol, src_ip, src_port, dst_ip, dst_host, dst_port, uid, pid, process, process_args, process_cwd, rule, connection_key)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for rows.Next() {
		var r ConnectionRow
		if err := rows.Scan(&r.Time, &r.Node, &r.Action, &r.Protocol, &r.SrcIP, &r.SrcPort,
			&r.DstIP, &r.DstHost, &r.DstPort, &r.UID, &r.PID, &r.Process, &r.ProcessArgs, &r.ProcessCwd, &r.Rule); err != nil {
			return err
		}
		r.Process = truncateStoredText(r.Process, maxStoredProcessPathLen)
		r.ProcessArgs = truncateStoredText(r.ProcessArgs, maxStoredProcessArgsLen)
		r.ProcessCwd = truncateStoredText(r.ProcessCwd, maxStoredProcessCwdLen)
		key := connectionKey(r.Node, r.Action, r.Protocol, r.SrcIP, r.SrcPort, r.DstIP, r.DstHost, r.DstPort, r.UID, r.PID, r.Process, r.ProcessArgs)
		if _, err := stmt.Exec(r.Time, r.Node, r.Action, r.Protocol, r.SrcIP, r.SrcPort, r.DstIP, r.DstHost, r.DstPort, r.UID, r.PID, r.Process, r.ProcessArgs, r.ProcessCwd, r.Rule, key); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.Exec(`DROP TABLE connections`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE connections_new RENAME TO connections`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	if err := d.createConnectionIndexes(); err != nil {
		return err
	}
	if err := d.Compact(); err != nil {
		return fmt.Errorf("compact after connections migration: %w", err)
	}
	return nil
}

func (d *DB) hasColumn(table, column string) (bool, error) {
	rows, err := d.conn.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var defaultValue any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}
