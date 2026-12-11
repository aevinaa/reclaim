package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/phoenixmesh/phoenixmesh/internal/wal"
)

// Txn is one committed ledger transaction.
type Txn struct {
	Seq            int64  `json:"txn_seq"`
	Caller         string `json:"caller"`
	IdempotencyKey string `json:"idempotency_key"`
	RequestHash    string `json:"request_hash"`
	Credential     string `json:"credential"` // normal | recovery
	EpochID        string `json:"epoch_id,omitempty"`
	Kid            string `json:"kid"`
	Action         string `json:"action"`
	Resource       string `json:"resource"`
	Amount         int64  `json:"amount_cents"`
	Memo           string `json:"memo"`
	TrustSeq       int64  `json:"trust_seq_at_commit"`
	CommittedAt    string `json:"committed_at"`
}

var ErrDuplicateKey = errors.New("idempotency key already used")

// Store persists committed transactions. Insert must be durable when it returns.
type Store interface {
	Insert(ctx context.Context, t Txn) (int64, error)
	ByKey(ctx context.Context, caller, key string) (*Txn, error)
	List(ctx context.Context, limit int) ([]Txn, error)
	MaxSeq(ctx context.Context) (int64, error)
	Close() error
}

// ---------------- file store (local profile) ----------------

type FileStore struct {
	mu   sync.Mutex
	log  *wal.Log
	rows []Txn
	keys map[string]int
}

func OpenFileStore(dir string) (*FileStore, error) {
	l, rec, err := wal.Open(dir)
	if err != nil {
		return nil, err
	}
	fs := &FileStore{log: l, keys: map[string]int{}}
	if rec.Snapshot != nil {
		if err := json.Unmarshal(rec.Snapshot, &fs.rows); err != nil {
			l.Close()
			return nil, fmt.Errorf("%w: ledger snapshot", wal.ErrCorrupted)
		}
	}
	for _, r := range rec.Records {
		var t Txn
		if err := json.Unmarshal(r, &t); err != nil {
			l.Close()
			return nil, fmt.Errorf("%w: ledger record", wal.ErrCorrupted)
		}
		fs.rows = append(fs.rows, t)
	}
	for i, t := range fs.rows {
		fs.keys[t.Caller+"\x00"+t.IdempotencyKey] = i
	}
	return fs, nil
}

func (f *FileStore) Insert(_ context.Context, t Txn) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, dup := f.keys[t.Caller+"\x00"+t.IdempotencyKey]; dup {
		return 0, ErrDuplicateKey
	}
	t.Seq = int64(len(f.rows)) + 1
	if err := f.log.Append(t); err != nil {
		return 0, err
	}
	f.rows = append(f.rows, t)
	f.keys[t.Caller+"\x00"+t.IdempotencyKey] = len(f.rows) - 1
	if f.log.Pending() > 5000 {
		_ = f.log.Snapshot(f.rows)
	}
	return t.Seq, nil
}

func (f *FileStore) ByKey(_ context.Context, caller, key string) (*Txn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i, ok := f.keys[caller+"\x00"+key]; ok {
		t := f.rows[i]
		return &t, nil
	}
	return nil, nil
}

func (f *FileStore) List(_ context.Context, limit int) ([]Txn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]Txn(nil), f.rows...)
	sort.Slice(out, func(i, j int) bool { return out[i].Seq > out[j].Seq })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *FileStore) MaxSeq(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.rows)), nil
}

func (f *FileStore) Close() error { return f.log.Close() }

// ---------------- PostgreSQL store (Docker profile) ----------------

// Migration is applied at start-up (also shipped as backend/migrations/001_ledger.sql).
const Migration = `
CREATE TABLE IF NOT EXISTS ledger_transactions (
    txn_seq          BIGSERIAL PRIMARY KEY,
    caller           TEXT        NOT NULL,
    idempotency_key  TEXT        NOT NULL,
    request_hash     TEXT        NOT NULL,
    credential       TEXT        NOT NULL CHECK (credential IN ('normal','recovery')),
    epoch_id         TEXT        NOT NULL DEFAULT '',
    kid              TEXT        NOT NULL,
    action           TEXT        NOT NULL,
    resource         TEXT        NOT NULL,
    amount_cents     BIGINT      NOT NULL,
    memo             TEXT        NOT NULL DEFAULT '',
    trust_seq        BIGINT      NOT NULL,
    committed_at     TEXT        NOT NULL,
    UNIQUE (caller, idempotency_key)
);
CREATE INDEX IF NOT EXISTS ledger_transactions_epoch ON ledger_transactions (epoch_id);
`

type PGStore struct{ db *sql.DB }

// OpenPGStore uses the pgx database/sql driver ("pgx", registered by
// github.com/jackc/pgx/v5/stdlib imported in run.go).
func OpenPGStore(ctx context.Context, url string) (*PGStore, error) {
	db, err := sql.Open("pgx", url)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("postgres: %w", err)
	}
	if _, err := db.ExecContext(ctx, "SET synchronous_commit = on"); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, Migration); err != nil {
		db.Close()
		return nil, fmt.Errorf("postgres migration: %w", err)
	}
	return &PGStore{db: db}, nil
}

func (p *PGStore) Insert(ctx context.Context, t Txn) (int64, error) {
	var seq int64
	err := p.db.QueryRowContext(ctx, `INSERT INTO ledger_transactions
		(caller, idempotency_key, request_hash, credential, epoch_id, kid, action, resource, amount_cents, memo, trust_seq, committed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (caller, idempotency_key) DO NOTHING RETURNING txn_seq`,
		t.Caller, t.IdempotencyKey, t.RequestHash, t.Credential, t.EpochID, t.Kid, t.Action, t.Resource, t.Amount, t.Memo, t.TrustSeq, t.CommittedAt).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrDuplicateKey
	}
	return seq, err
}

const pgCols = `txn_seq, caller, idempotency_key, request_hash, credential, epoch_id, kid, action, resource, amount_cents, memo, trust_seq, committed_at`

func scanTxn(s interface{ Scan(...any) error }) (Txn, error) {
	var t Txn
	err := s.Scan(&t.Seq, &t.Caller, &t.IdempotencyKey, &t.RequestHash, &t.Credential, &t.EpochID, &t.Kid, &t.Action, &t.Resource, &t.Amount, &t.Memo, &t.TrustSeq, &t.CommittedAt)
	return t, err
}

func (p *PGStore) ByKey(ctx context.Context, caller, key string) (*Txn, error) {
	t, err := scanTxn(p.db.QueryRowContext(ctx, `SELECT `+pgCols+` FROM ledger_transactions WHERE caller=$1 AND idempotency_key=$2`, caller, key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (p *PGStore) List(ctx context.Context, limit int) ([]Txn, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := p.db.QueryContext(ctx, `SELECT `+pgCols+` FROM ledger_transactions ORDER BY txn_seq DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Txn
	for rows.Next() {
		t, err := scanTxn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PGStore) MaxSeq(ctx context.Context) (int64, error) {
	var n sql.NullInt64
	err := p.db.QueryRowContext(ctx, `SELECT MAX(txn_seq) FROM ledger_transactions`).Scan(&n)
	return n.Int64, err
}

func (p *PGStore) Close() error { return p.db.Close() }
