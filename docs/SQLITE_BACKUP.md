# Verified SQLite backup and restore rehearsal

The repository provides tools for preserving and rehearsing recovery of local
synthetic SQLite server data. These utilities do not make the prototype
production-ready or compatible with the unchanged AOW APK.

## Create and verify a backup

```sh
mkdir -p ./backups
python -m tools.sqlite_backup ./var/aow_mock.sqlite3 ./backups/aow_mock-before-change.sqlite3
python -m tools.sqlite_backup --verify-only ./backups/aow_mock-before-change.sqlite3
```

The backup utility opens the source through SQLite `mode=ro`, uses the online
backup API (including committed WAL content), checks `quick_check` and
`foreign_key_check`, and publishes atomically without replacing an existing
path. The destination filesystem must support hard links; otherwise it fails
closed.

## Rehearse a restore

Choose a destination path that does not exist:

```sh
python -m tools.sqlite_restore_rehearsal ./backups/aow_mock-before-change.sqlite3 ./restore-check/aow_mock.sqlite3
```

The rehearsal:

1. Verifies the source backup in read-only mode before creating output.
2. Restores with SQLite's online backup API into a private temporary file in
   the destination directory.
3. Rechecks SQLite integrity and foreign keys on the restored copy.
4. Detects recognized base and extended synthetic schemas. If base tables are
   present, it runs the read-only base schema preflight. If extended domain
   tables are present, it runs the read-only domain audit. Partial recognized
   schemas fail closed; a database with no recognized synthetic schema is
   rejected.
5. Publishes the audited restore with an atomic no-replace hard link.

The source backup is never opened for writing. The destination must not exist;
the command never overwrites it. Failed rehearsals remove their temporary file
and do not publish a usable restore. The tool does not start a listener, migrate
schemas, repair rows, or delete source data.

The JSON report contains aggregate table/schema metadata only; it does not
include database rows, credentials, session tokens or packet bytes.

## Safety and scope

Keep databases and backups private and outside this public repository. Never
commit the APK, extracted assets, player data, credentials or traffic captures.
A successful rehearsal proves only that the local synthetic database can be
restored and passes the applicable local integrity/schema audits. It does not
establish AOW packet semantics, authentication compatibility, production
readiness or unchanged-APK end-to-end behavior.
