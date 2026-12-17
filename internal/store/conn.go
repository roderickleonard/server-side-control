package store

import (
	"context"
	"database/sql/driver"
	"errors"

	"github.com/go-sql-driver/mysql"
)

// readRetryConnector hands out MySQL connections that report a connection
// which dropped while preparing a statement or running a query as a bad
// connection, so database/sql retries the call on a fresh one.
//
// The driver already discards pooled connections it can see are closed, but a
// connection the server closes after that check (for example while MySQL
// restarts) fails with mysql.ErrInvalidConn, which database/sql never retries:
// the first page or sign-in after a restart then fails. Preparing a statement
// has no effect on data and every query this store runs is a SELECT, so running
// them again is safe. Exec is left alone because the server may already have
// applied the change.
type readRetryConnector struct {
	driver.Connector
}

func (c readRetryConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &readRetryConn{conn: conn}, nil
}

// mysqlConn is the set of interfaces the go-sql-driver connection implements;
// readRetryConn has to offer all of them or database/sql falls back to slower
// or different behaviour.
type mysqlConn interface {
	driver.Conn
	driver.ConnPrepareContext
	driver.ConnBeginTx
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.Validator
	driver.NamedValueChecker
}

type readRetryConn struct {
	conn driver.Conn
}

var _ mysqlConn = (*readRetryConn)(nil)

func retryableRead(err error) error {
	if errors.Is(err, mysql.ErrInvalidConn) {
		return driver.ErrBadConn
	}
	return err
}

func (c *readRetryConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.conn.Prepare(query)
	return stmt, retryableRead(err)
}

func (c *readRetryConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.conn.(driver.ConnPrepareContext); ok {
		stmt, err := p.PrepareContext(ctx, query)
		return stmt, retryableRead(err)
	}
	return c.Prepare(query)
}

func (c *readRetryConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q, ok := c.conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := q.QueryContext(ctx, query, args)
	return rows, retryableRead(err)
}

func (c *readRetryConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	e, ok := c.conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return e.ExecContext(ctx, query, args)
}

func (c *readRetryConn) Close() error {
	return c.conn.Close()
}

func (c *readRetryConn) Begin() (driver.Tx, error) {
	return c.conn.Begin() //nolint:staticcheck // part of driver.Conn
}

func (c *readRetryConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.conn.Begin() //nolint:staticcheck // fallback for drivers without BeginTx
}

func (c *readRetryConn) Ping(ctx context.Context) error {
	if p, ok := c.conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *readRetryConn) ResetSession(ctx context.Context) error {
	if r, ok := c.conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *readRetryConn) IsValid() bool {
	if v, ok := c.conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *readRetryConn) CheckNamedValue(nv *driver.NamedValue) error {
	if n, ok := c.conn.(driver.NamedValueChecker); ok {
		return n.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}
