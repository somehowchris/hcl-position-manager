//! Only this module can access the open redb handle. Store operations
//! borrow transactions and cannot commit without invalidating finality checks.

use redb::{Durability, ReadTransaction, ReadableDatabase, WriteTransaction};

use super::{StateError, StateStore};

#[derive(Debug)]
pub(super) struct Database(redb::Database);

pub(in crate::state) enum WriteOutcome {
    Changed,
    Unchanged,
}

impl StateStore {
    pub(in crate::state) fn open_database(db: redb::Database) -> Result<Self, StateError> {
        Self::initialize(Database(db))
    }

    /// Runs `f` in a single write transaction with immediate durability.
    /// A callback error rolls back. A commit error can leave durable changes.
    pub(in crate::state) fn write(
        &self,
        f: impl FnOnce(&WriteTransaction) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        self.write_if_changed(|txn| {
            f(txn)?;
            Ok(WriteOutcome::Changed)
        })
    }

    /// Decide under the writer lock. An exact retry has made no changes, so
    /// abort it without a disk sync or invalidating the finality checks.
    pub(in crate::state) fn write_if_changed(
        &self,
        f: impl FnOnce(&WriteTransaction) -> Result<WriteOutcome, StateError>,
    ) -> Result<(), StateError> {
        let mut txn = self.db.0.begin_write()?;
        txn.set_durability(Durability::Immediate)?;
        if matches!(f(&txn)?, WriteOutcome::Unchanged) {
            txn.abort()?;
            return Ok(());
        }
        // Invalidate prior scans at the only commit gate. Neither operation
        // takes the reader cache lock, even when a scan is in progress.
        let generation = self.finality_checks.begin_commit();
        txn.commit()?;
        self.finality_checks.finish_commit(generation);
        Ok(())
    }

    /// Runs `f` in one read transaction.
    pub(in crate::state) fn read<T>(
        &self,
        f: impl FnOnce(&ReadTransaction) -> Result<T, StateError>,
    ) -> Result<T, StateError> {
        let txn = self.db.0.begin_read()?;
        f(&txn)
    }
}
