# An event database written by the TypeScript version

`ts-written.db` is a `palisade.db` written by the TypeScript implementation (sql.js 1.14.1, Node
24.14.0) with the `src/` tree of commit `d829a98`, unchanged at `db77c81`. It proves that the Rust
store opens, migrates and reads the files TS users already have (`docs/rust-migration.md`,
Compatibility contract, SQLite). It replaces the sql.js-specific checks of the TS suite.

## How it was made

A throwaway script, run once with `vite-node` against that tree and not kept in the repository:

1. `new EventDatabase('testdata/store/ts-written.db')`, `initialize()` (the TS schema and its
   `meta` migration), then `new EventLogger(db)`.
2. Nine `logEvent` calls, 15 ms apart so that no two events share a timestamp: blocked, warned and
   allowed requests from both providers, a `canary_triggered` event (logged with `offset: -1`, as
   the TS proxy did), a `policy_violation` with Tier 3 matches and metadata, an `anomaly_detected`
   event, and skill ids `web-research`, `summarizer` and `analyzer`. Matched text and metadata
   include a quote, a backslash, a tab, a newline and non-ASCII characters. Pattern hit counts are
   5, 4, 3, 2 and 1, so the top-pattern order never rests on a tie.
3. `logger.close()` and `db.close()`, which wrote the file through sql.js `export()`.
4. The outputs the tests compare against, captured from the same tree:

| File | What it holds |
|---|---|
| `ts-written.rows.json` | Every row of `events`, `pattern_stats`, `skill_trust`, `meta`, `tier3_cost_ledger` and `sqlite_sequence` (`SELECT * ... ORDER BY rowid`), and `sqlite_master`, as sql.js read them back from the file |
| `ts-written.audit.json`, `ts-written.audit.txt` | What `palisade audit --since 100000d` printed, with `--format json` and in text form (`FORCE_COLOR=0`) |
| `ts-written.report.json`, `ts-written.report.txt` | The same for `palisade report --since 100000d`; `generated`, `period` and the `Period:` line hold that run's own times |

The commands ran on copies of the database, because they rewrite the file when they close it.

## Tests that use it

- `crates/palisade/tests/store_ts_written.rs`: the database migrates idempotently and every row
  reads back as stored; a fresh Rust database has the same `sqlite_master`; Rust writes event rows
  byte for byte as TS did.
- `crates/palisade/tests/cli_audit_report.rs` (`ts_written`): `audit` and `report` print what the
  TS commands printed.

The TypeScript tree is deleted at the cut-over, so the database cannot be regenerated from this
repository afterwards. Treat these files as frozen.
