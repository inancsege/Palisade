//! The SQLite event store (TS `src/logging/database.ts`): open, schema, indexes and `meta`
//! migrations, identical to the files sql.js wrote. Implemented by the store task, which owns
//! this directory.

pub mod events;
pub mod skill_trust;
