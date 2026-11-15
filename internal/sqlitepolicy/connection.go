// Package sqlitepolicy preserves connection-local safety settings when
// database/sql replaces a physical SQLite connection.
package sqlitepolicy

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"

	"modernc.org/sqlite"
)

type setting struct {
	name  string
	value int64
}

type connector struct {
	driver.Connector
	pages  int64
	memory bool
}

// Open leaves database identity, schema and persistent journal-mode validation
// to the caller. It changes no path/URI interpretation and registers no global
// hooks. Its connection-local policy runs before any caller SQL, on every open.
func Open(path string, maxBytes int64, memoryTemporary bool) (*sql.DB, error) {
	if maxBytes < 4096 {
		return nil, errors.New("SQLite connection requires at least one database page")
	}
	base, err := sqlite.NewConnector(path)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(&connector{Connector: base, pages: maxBytes / 4096, memory: memoryTemporary}), nil
}

func (c *connector) Connect(ctx context.Context) (_ driver.Conn, resultErr error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			_ = conn.Close()
		}
	}()
	query, ok := conn.(sqlite.ExecQuerierContext)
	if !ok {
		return nil, errors.New("SQLite connection does not support context policy setup")
	}
	settings := []setting{
		{"busy_timeout", 100},
		{"synchronous", 3}, // EXTRA, including the DELETE journal directory sync.
		{"cache_size", -2048},
		{"max_page_count", c.pages},
	}
	if c.memory {
		settings = append(settings, setting{"temp_store", 2})
	}
	for _, setting := range settings {
		if _, err := query.ExecContext(ctx, fmt.Sprintf("PRAGMA %s=%d", setting.name, setting.value), nil); err != nil {
			return nil, fmt.Errorf("SQLite connection policy %s: %w", setting.name, err)
		}
		// Some pragmas silently ignore unsupported values; page limits can be
		// raised to the current file size. Read back rather than trusting Exec.
		rows, err := query.QueryContext(ctx, "PRAGMA "+setting.name, nil)
		if err != nil {
			return nil, fmt.Errorf("SQLite connection policy readback %s: %w", setting.name, err)
		}
		values := make([]driver.Value, 1)
		err = rows.Next(values)
		closeErr := rows.Close()
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("SQLite connection policy readback %s: %w", setting.name, err)
		}
		if err != nil || closeErr != nil || values[0] != setting.value {
			return nil, fmt.Errorf("SQLite connection policy %s did not retain required value", setting.name)
		}
	}
	// Each event database already has one process lease and one pooled
	// connection. Keep its SQLite lock between transactions to avoid repeated
	// journal/directory churn. Live inspection goes through the owning API;
	// maintenance readers must acquire the stopped database's lease.
	if _, err := query.ExecContext(ctx, "PRAGMA locking_mode=EXCLUSIVE", nil); err != nil {
		return nil, fmt.Errorf("SQLite connection policy locking_mode: %w", err)
	}
	rows, err := query.QueryContext(ctx, "PRAGMA locking_mode", nil)
	if err != nil {
		return nil, fmt.Errorf("SQLite connection policy readback locking_mode: %w", err)
	}
	values := make([]driver.Value, 1)
	err = rows.Next(values)
	closeErr := rows.Close()
	if err != nil || closeErr != nil || values[0] != "exclusive" {
		return nil, errors.New("SQLite connection policy locking_mode did not retain required value")
	}
	return conn, nil
}
