package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// fakeConnector hands out connections; the first `dead` of them behave like a
// connection the server closed after the driver's liveness check.
type fakeConnector struct {
	mu       sync.Mutex
	opened   int
	dead     int
	queryErr error
}

func (c *fakeConnector) Connect(context.Context) (driver.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opened++
	return &fakeConn{dead: c.opened <= c.dead, queryErr: c.queryErr}, nil
}

func (c *fakeConnector) Driver() driver.Driver { return nil }

func (c *fakeConnector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opened
}

type fakeConn struct {
	dead     bool
	queryErr error
}

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not used") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("not used") }

func (c *fakeConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	if c.dead {
		return nil, mysql.ErrInvalidConn
	}
	if c.queryErr != nil {
		return nil, c.queryErr
	}
	return &fakeRows{}, nil
}

func (c *fakeConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	if c.dead {
		return nil, mysql.ErrInvalidConn
	}
	return driver.RowsAffected(1), nil
}

type fakeRows struct{ done bool }

func (r *fakeRows) Columns() []string { return []string{"a"} }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = int64(7)
	return nil
}

func openFake(t *testing.T, c *fakeConnector) *sql.DB {
	t.Helper()
	db := sql.OpenDB(readRetryConnector{Connector: c})
	t.Cleanup(func() { db.Close() })
	return db
}

func TestReadRetryConnRetriesQueryOnDroppedConnection(t *testing.T) {
	c := &fakeConnector{dead: 2}
	db := openFake(t, c)

	var got int
	if err := db.QueryRowContext(context.Background(), "SELECT a FROM x").Scan(&got); err != nil {
		t.Fatalf("query after dropped connections: %v", err)
	}
	if got != 7 {
		t.Fatalf("got %d, want 7", got)
	}
	if c.count() != 3 {
		t.Fatalf("opened %d connections, want 3 (two dropped, one good)", c.count())
	}
}

func TestReadRetryConnDoesNotRetryExec(t *testing.T) {
	c := &fakeConnector{dead: 1}
	db := openFake(t, c)

	_, err := db.ExecContext(context.Background(), "UPDATE x SET a = 1")
	if !errors.Is(err, mysql.ErrInvalidConn) {
		t.Fatalf("exec error = %v, want mysql.ErrInvalidConn", err)
	}
	if c.count() != 1 {
		t.Fatalf("opened %d connections, want 1: a write must not run twice", c.count())
	}
}

func TestReadRetryConnKeepsOtherErrors(t *testing.T) {
	queryErr := &mysql.MySQLError{Number: 1064, Message: "syntax"}
	c := &fakeConnector{queryErr: queryErr}
	db := openFake(t, c)

	var got int
	err := db.QueryRowContext(context.Background(), "SELEC").Scan(&got)
	var myErr *mysql.MySQLError
	if !errors.As(err, &myErr) || myErr.Number != 1064 {
		t.Fatalf("query error = %v, want the MySQL error unchanged", err)
	}
	if c.count() != 1 {
		t.Fatalf("opened %d connections, want 1", c.count())
	}
}

func TestOpenRejectsBadDSN(t *testing.T) {
	if _, err := Open("not a dsn"); err == nil {
		t.Fatal("Open accepted a malformed DSN")
	}
}

func TestPanelMySQLConfigPinsUTC(t *testing.T) {
	cfg, err := panelMySQLConfig("u:p@tcp(127.0.0.1:3306)/panel?parseTime=true")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Params["time_zone"] != "'+00:00'" || cfg.Loc != time.UTC {
		t.Fatalf("session must be UTC, got time_zone=%q loc=%v", cfg.Params["time_zone"], cfg.Loc)
	}

	cfg, err = panelMySQLConfig("u:p@tcp(127.0.0.1:3306)/panel?parseTime=true&time_zone=%27Europe%2FIstanbul%27")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Params["time_zone"] != "'Europe/Istanbul'" {
		t.Fatalf("a time zone set in the DSN is kept, got %q", cfg.Params["time_zone"])
	}

	if _, err := panelMySQLConfig("u:p@tcp(127.0.0.1:3306)/panel?loc=Nowhere%2FCity"); err == nil {
		t.Fatal("an unknown loc must be refused")
	}
}
