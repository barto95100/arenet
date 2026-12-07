// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see https://www.gnu.org/licenses/.

// Package banappeal is the Phase 1 foundation for the #363 ban-appeal
// self-serve form: a SQLite-backed store for appeal records plus an
// HMAC signed-token primitive (Sign/Verify with expiry) backed by a
// boot-generated signing seed.
//
// It lives on the dedicated security.db file (the same non-retention-
// pruned store the allowlist uses, #364) in its own *sql.DB handle and
// its own idempotent schema. Phase 1 wires NOTHING into the request
// path: there is no Caddy handler, HTTP route, CAPTCHA, alert source or
// UI here — those arrive in Phase 2/3. The package is reachable only
// from Go until those seams are installed.
package banappeal

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

// Status is an appeal's lifecycle state.
type Status string

const (
	// StatusPending is the initial state of a freshly submitted appeal.
	StatusPending Status = "pending"
	// StatusApproved marks an appeal the operator accepted (the ban is/was
	// lifted via the existing LAPI decision-delete in Phase 3).
	StatusApproved Status = "approved"
	// StatusRejected marks an appeal the operator declined.
	StatusRejected Status = "rejected"
)

// validResolution reports whether s is a terminal state Resolve accepts.
func validResolution(s Status) bool {
	return s == StatusApproved || s == StatusRejected
}

// MaxMessageLen is the store-level safety cap on an appeal message, in
// runes. It is a backstop; the final user-facing character limit (and
// the 2 KiB POST-body cap) are decided in Phase 2. Messages longer than
// this are truncated on write.
const MaxMessageLen = 1000

// signingSeedLen is the byte length of the HMAC signing seed.
const signingSeedLen = 32

// listLimitCap bounds a List call defensively.
const listLimitCap = 500

// Errors.
var (
	// ErrNotFound is returned when an appeal UUID does not resolve.
	ErrNotFound = errors.New("banappeal: not found")
	// ErrNotPending is returned by Resolve when the appeal exists but is
	// no longer pending — the single-use guarantee for the signed
	// unban/reject link (D2): a second resolution changes nothing.
	ErrNotPending = errors.New("banappeal: appeal is not pending")
)

// Appeal is one stored ban-appeal record.
type Appeal struct {
	ID         int64
	UUID       string
	CreatedAt  time.Time
	ClientIP   string
	DecisionID int64
	Scenario   string
	Message    string
	Status     Status
	ResolvedAt *time.Time
	ResolvedBy string
}

// NewAppeal is the Create payload.
type NewAppeal struct {
	ClientIP   string
	DecisionID int64
	Scenario   string
	Message    string
}

// ListFilter narrows a List call. Zero value = all, most-recent first.
type ListFilter struct {
	Status       Status    // optional exact-status filter
	CreatedSince time.Time // optional: only appeals created at/after this
	Limit        int       // clamped to listLimitCap
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS ban_appeals (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  appeal_uuid  TEXT    NOT NULL UNIQUE,
  created_at   INTEGER NOT NULL,
  client_ip    TEXT    NOT NULL DEFAULT '',
  decision_id  INTEGER NOT NULL DEFAULT 0,
  scenario     TEXT    NOT NULL DEFAULT '',
  message      TEXT    NOT NULL DEFAULT '',
  status       TEXT    NOT NULL DEFAULT 'pending',
  resolved_at  INTEGER,
  resolved_by  TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ban_appeals_created ON ban_appeals(created_at DESC);
CREATE TABLE IF NOT EXISTS ban_appeal_signing (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  seed       BLOB    NOT NULL,
  created_at INTEGER NOT NULL
);
`

// Store is the SQLite-backed ban-appeal store on security.db. The signing
// seed is cached in an atomic pointer so Sign/Verify are lock-free and a
// RotateSigningSeed swap is visible to all goroutines at once.
type Store struct {
	db   *sql.DB
	seed atomic.Pointer[[]byte]
}

// nowFunc is the clock seam (UTC) so timestamps and token expiry are
// testable.
var nowFunc = func() time.Time { return time.Now().UTC() }

// Open initialises the ban-appeal store at path (":memory:" for tests),
// applies the idempotent schema, and loads-or-creates the signing seed.
// WAL + busy_timeout let this handle coexist with the allowlist handle on
// the same security.db file.
func Open(ctx context.Context, path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("banappeal: sql.Open: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("banappeal: ping: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("banappeal: schema init: %w", err)
	}
	s := &Store{db: db}
	if err := s.loadOrCreateSeed(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the DB handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Create inserts a new pending appeal, generating its opaque public
// UUID (v4). The message is truncated to MaxMessageLen runes.
func (s *Store) Create(ctx context.Context, in NewAppeal) (Appeal, error) {
	if s == nil || s.db == nil {
		return Appeal{}, errors.New("banappeal: store closed")
	}
	now := nowFunc()
	a := Appeal{
		UUID:       uuid.NewString(),
		CreatedAt:  now.Truncate(time.Second),
		ClientIP:   in.ClientIP,
		DecisionID: in.DecisionID,
		Scenario:   in.Scenario,
		Message:    truncateRunes(in.Message, MaxMessageLen),
		Status:     StatusPending,
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO ban_appeals (appeal_uuid, created_at, client_ip, decision_id, scenario, message, status)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.UUID, a.CreatedAt.Unix(), a.ClientIP, a.DecisionID, a.Scenario, a.Message, string(a.Status))
	if err != nil {
		return Appeal{}, fmt.Errorf("banappeal: insert: %w", err)
	}
	if id, err := res.LastInsertId(); err == nil {
		a.ID = id
	}
	return a, nil
}

// GetByUUID returns the appeal with the given public UUID.
func (s *Store) GetByUUID(ctx context.Context, appealUUID string) (Appeal, bool, error) {
	return s.getBy(ctx, "appeal_uuid", appealUUID)
}

// GetByID returns the appeal with the given internal row id.
func (s *Store) GetByID(ctx context.Context, id int64) (Appeal, bool, error) {
	return s.getBy(ctx, "id", id)
}

func (s *Store) getBy(ctx context.Context, col string, val any) (Appeal, bool, error) {
	if s == nil || s.db == nil {
		return Appeal{}, false, errors.New("banappeal: store closed")
	}
	// col is a package-internal literal ("appeal_uuid" | "id"), never user input.
	row := s.db.QueryRowContext(ctx,
		`SELECT id, appeal_uuid, created_at, client_ip, decision_id, scenario, message, status, resolved_at, resolved_by
		 FROM ban_appeals WHERE `+col+` = ?`, val)
	a, err := scanAppeal(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Appeal{}, false, nil
	}
	if err != nil {
		return Appeal{}, false, fmt.Errorf("banappeal: get: %w", err)
	}
	return a, true, nil
}

// List returns appeals, most-recent first, honouring an optional status
// filter and a capped limit.
func (s *Store) List(ctx context.Context, f ListFilter) ([]Appeal, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("banappeal: store closed")
	}
	limit := f.Limit
	if limit <= 0 || limit > listLimitCap {
		limit = listLimitCap
	}
	q := `SELECT id, appeal_uuid, created_at, client_ip, decision_id, scenario, message, status, resolved_at, resolved_by
	      FROM ban_appeals WHERE 1=1`
	args := []any{}
	if f.Status != "" {
		q += ` AND status = ?`
		args = append(args, string(f.Status))
	}
	if !f.CreatedSince.IsZero() {
		q += ` AND created_at >= ?`
		args = append(args, f.CreatedSince.UTC().Unix())
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("banappeal: list: %w", err)
	}
	defer rows.Close()
	var out []Appeal
	for rows.Next() {
		a, err := scanAppeal(rows)
		if err != nil {
			return nil, fmt.Errorf("banappeal: scan: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Resolve transitions a PENDING appeal to a terminal status (approved or
// rejected), stamping resolved_at/by. It is single-use: the UPDATE is
// guarded by `status = 'pending'`, so a second call on an already-resolved
// appeal affects no rows and returns ErrNotPending (the D2 anti-replay for
// the signed unban/reject link). An unknown UUID returns ErrNotFound.
func (s *Store) Resolve(ctx context.Context, appealUUID string, status Status, by string) (Appeal, error) {
	if s == nil || s.db == nil {
		return Appeal{}, errors.New("banappeal: store closed")
	}
	if !validResolution(status) {
		return Appeal{}, fmt.Errorf("banappeal: invalid resolution status %q", status)
	}
	resolvedAt := nowFunc().Truncate(time.Second)
	res, err := s.db.ExecContext(ctx,
		`UPDATE ban_appeals SET status = ?, resolved_at = ?, resolved_by = ?
		 WHERE appeal_uuid = ? AND status = ?`,
		string(status), resolvedAt.Unix(), by, appealUUID, string(StatusPending))
	if err != nil {
		return Appeal{}, fmt.Errorf("banappeal: resolve: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// Either the UUID does not exist, or it exists but is not pending.
		if _, found, gerr := s.GetByUUID(ctx, appealUUID); gerr != nil {
			return Appeal{}, gerr
		} else if !found {
			return Appeal{}, ErrNotFound
		}
		return Appeal{}, ErrNotPending
	}
	a, _, err := s.GetByUUID(ctx, appealUUID)
	if err != nil {
		return Appeal{}, err
	}
	return a, nil
}

// CountSince returns the number of appeals created at or after t. Backs the
// ban_appeal count-over-window alert source (P3a). Index-friendly
// (created_at is indexed).
func (s *Store) CountSince(ctx context.Context, t time.Time) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("banappeal: store closed")
	}
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM ban_appeals WHERE created_at >= ?`, t.UTC().Unix()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("banappeal: count since: %w", err)
	}
	return n, nil
}

// --- signing seed lifecycle ------------------------------------------------

// loadOrCreateSeed reads the singleton signing seed, generating and
// persisting one on first boot. The seed is cached in s.seed.
func (s *Store) loadOrCreateSeed(ctx context.Context) error {
	var seed []byte
	err := s.db.QueryRowContext(ctx, `SELECT seed FROM ban_appeal_signing WHERE id = 1`).Scan(&seed)
	if errors.Is(err, sql.ErrNoRows) {
		seed, err = s.generateAndStoreSeed(ctx)
		if err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("banappeal: load seed: %w", err)
	}
	if len(seed) == 0 {
		return errors.New("banappeal: empty signing seed")
	}
	cp := append([]byte(nil), seed...)
	s.seed.Store(&cp)
	return nil
}

// generateAndStoreSeed creates a fresh random seed and upserts it into the
// singleton row, returning the new seed.
func (s *Store) generateAndStoreSeed(ctx context.Context) ([]byte, error) {
	seed := make([]byte, signingSeedLen)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("banappeal: seed entropy: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO ban_appeal_signing (id, seed, created_at) VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET seed = excluded.seed, created_at = excluded.created_at`,
		seed, nowFunc().Unix()); err != nil {
		return nil, fmt.Errorf("banappeal: store seed: %w", err)
	}
	return seed, nil
}

// RotateSigningSeed regenerates and persists the signing seed, atomically
// swapping it in memory. Every token signed with the previous seed stops
// verifying (D2: a compromised seed, or a deliberate rotation, invalidates
// all pending signed links — accepted). Admin-triggered; no public surface
// in Phase 1 (the endpoint that calls this lands in Phase 3).
func (s *Store) RotateSigningSeed(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("banappeal: store closed")
	}
	seed, err := s.generateAndStoreSeed(ctx)
	if err != nil {
		return err
	}
	cp := append([]byte(nil), seed...)
	s.seed.Store(&cp)
	return nil
}

// currentSeed returns a copy of the live signing seed.
func (s *Store) currentSeed() []byte {
	p := s.seed.Load()
	if p == nil {
		return nil
	}
	return *p
}

// --- row scanning ----------------------------------------------------------

type scanner interface {
	Scan(dest ...any) error
}

func scanAppeal(sc scanner) (Appeal, error) {
	var (
		a          Appeal
		createdAt  int64
		resolvedAt sql.NullInt64
		status     string
	)
	if err := sc.Scan(&a.ID, &a.UUID, &createdAt, &a.ClientIP, &a.DecisionID,
		&a.Scenario, &a.Message, &status, &resolvedAt, &a.ResolvedBy); err != nil {
		return Appeal{}, err
	}
	a.CreatedAt = time.Unix(createdAt, 0).UTC()
	a.Status = Status(status)
	if resolvedAt.Valid {
		t := time.Unix(resolvedAt.Int64, 0).UTC()
		a.ResolvedAt = &t
	}
	return a, nil
}

// truncateRunes clamps s to at most n runes (never splits a multibyte rune).
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
