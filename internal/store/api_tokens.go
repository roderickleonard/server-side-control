package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// APIToken is a read-only access token for the mobile app. Only the SHA-256
// hash of the token is stored; the token itself is shown once when created.
type APIToken struct {
	ID         int64
	Owner      string
	Label      string
	Prefix     string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

var ErrAPITokenNotFound = errors.New("api token not found")

func (s *Store) ensureAPITokensTable(ctx context.Context) error {
	if s == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS panel_api_tokens (
			id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
			owner VARCHAR(191) NOT NULL,
			label VARCHAR(191) NOT NULL DEFAULT '',
			token_prefix VARCHAR(32) NOT NULL DEFAULT '',
			token_hash CHAR(64) NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			last_used_at TIMESTAMP NULL DEFAULT NULL,
			UNIQUE KEY uniq_panel_api_tokens_hash (token_hash),
			INDEX idx_panel_api_tokens_owner (owner)
		)`)
	return err
}

func (s *Store) CreateAPIToken(ctx context.Context, owner string, label string, prefix string, tokenHash string) error {
	owner, label = strings.TrimSpace(owner), strings.TrimSpace(label)
	if owner == "" || len(tokenHash) != 64 {
		return fmt.Errorf("owner and token hash are required")
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO panel_api_tokens (owner, label, token_prefix, token_hash) VALUES (?, ?, ?, ?)`, owner, label, prefix, tokenHash); err != nil {
		return fmt.Errorf("create api token: %w", err)
	}
	return nil
}

func (s *Store) ListAPITokens(ctx context.Context, owner string) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, owner, label, token_prefix, created_at, last_used_at FROM panel_api_tokens WHERE owner = ? ORDER BY created_at DESC, id DESC`, strings.TrimSpace(owner))
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	defer rows.Close()
	tokens := []APIToken{}
	for rows.Next() {
		var token APIToken
		var lastUsed sql.NullTime
		if err := rows.Scan(&token.ID, &token.Owner, &token.Label, &token.Prefix, &token.CreatedAt, &lastUsed); err != nil {
			return nil, fmt.Errorf("scan api token: %w", err)
		}
		if lastUsed.Valid {
			used := lastUsed.Time
			token.LastUsedAt = &used
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// FindAPITokenByHash returns the token with this hash and marks it used.
func (s *Store) FindAPITokenByHash(ctx context.Context, tokenHash string) (APIToken, error) {
	var token APIToken
	err := s.db.QueryRowContext(ctx, `SELECT id, owner, label, token_prefix, created_at FROM panel_api_tokens WHERE token_hash = ? LIMIT 1`, tokenHash).
		Scan(&token.ID, &token.Owner, &token.Label, &token.Prefix, &token.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrAPITokenNotFound
	}
	if err != nil {
		return APIToken{}, fmt.Errorf("find api token: %w", err)
	}
	// Recording the last use is best effort and limited to once a minute.
	_, _ = s.db.ExecContext(ctx, `UPDATE panel_api_tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = ? AND (last_used_at IS NULL OR last_used_at < CURRENT_TIMESTAMP - INTERVAL 1 MINUTE)`, token.ID)
	return token, nil
}

func (s *Store) DeleteAPIToken(ctx context.Context, owner string, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM panel_api_tokens WHERE id = ? AND owner = ?`, id, strings.TrimSpace(owner))
	if err != nil {
		return fmt.Errorf("delete api token: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrAPITokenNotFound
	}
	return nil
}
