package sqlitepolicy

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
)

type fakeConnector struct{ conn *fakeConn }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) { return c.conn, nil }
func (c fakeConnector) Driver() driver.Driver                        { return nil }

type fakeConn struct {
	closed bool
	wrong  string
	values map[string]driver.Value
}

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *fakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *fakeConn) Close() error                        { c.closed = true; return nil }
func (c *fakeConn) ExecContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(query, "PRAGMA "), "=")
	value, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		if parts[0] != "locking_mode" {
			return nil, err
		}
		c.values[parts[0]] = strings.ToLower(parts[1])
		return driver.RowsAffected(0), nil
	}
	c.values[parts[0]] = value
	return driver.RowsAffected(0), nil
}
func (c *fakeConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	name := strings.TrimPrefix(query, "PRAGMA ")
	value := c.values[name]
	if name == c.wrong {
		if n, ok := value.(int64); ok {
			value = n + 1
		} else {
			value = "normal"
		}
	}
	return &fakeRows{value: value}, nil
}

type fakeRows struct {
	value driver.Value
	done  bool
}

func (*fakeRows) Columns() []string { return []string{"value"} }
func (*fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(values []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	values[0] = r.value
	return nil
}

func TestConnectionSetupFailsClosedOnEveryIgnoredSetting(t *testing.T) {
	for _, name := range []string{"synchronous", "busy_timeout", "cache_size", "max_page_count", "temp_store", "locking_mode"} {
		t.Run(name, func(t *testing.T) {
			raw := &fakeConn{wrong: name, values: map[string]driver.Value{}}
			c := &connector{Connector: fakeConnector{raw}, pages: 2048, memory: true}
			conn, err := c.Connect(context.Background())
			if err == nil || conn != nil || !raw.closed || !strings.Contains(err.Error(), name) {
				t.Fatalf("unsafe connection escaped: conn=%v error=%v closed=%v", conn, err, raw.closed)
			}
		})
	}
}

func TestCancelledConnectionSetupClosesPhysicalConnection(t *testing.T) {
	raw := &fakeConn{values: map[string]driver.Value{}}
	c := &connector{Connector: fakeConnector{raw}, pages: 2048}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := c.Connect(ctx)
	if conn != nil || !errors.Is(err, context.Canceled) || !raw.closed {
		t.Fatalf("cancelled connection escaped: conn=%v error=%v closed=%v", conn, err, raw.closed)
	}
}
