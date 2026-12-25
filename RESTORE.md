# RESTORE.md

Generated from Bonus Check B3 (PDF p. 62). Backups only count if a restore has been tested.

## Backup inventory
| Asset | Frequency | Location (isolated from production credentials) | Retention | PITR available? |
|---|---|---|---|---|

## Restore to a NEW environment (never overwrite production during a test)
1. Create a fresh empty database and directory in a separate environment.
2. Obtain the backup from the isolated backup location using backup-only credentials.
3. SQLite example: `sqlite3 NEW_DB_PATH < BACKUP_SQL_FILE` or use `sqlite3.Connection.backup()` from an online snapshot.
4. Restore uploaded files from the isolated file backup.
5. Verify row counts for users, orders and uploads; confirm login works with a dedicated test account.
6. Record the date, duration and any errors in the restore log.

## Test restore cadence
- Quarterly, and after every major migration.
- Verify production credentials cannot delete backups.
