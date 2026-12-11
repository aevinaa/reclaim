-- RECLAIM v2 ledger schema (PostgreSQL). Applied automatically by ledger-service at start-up;
-- kept here for review and manual application. Trust state (revocations, receipts) lives in the
-- ledger's own fsynced WAL, not in this database (ARCHITECTURE_V2 §9.5, §12.2).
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
