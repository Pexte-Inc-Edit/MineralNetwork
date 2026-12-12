import { DatabaseSync } from 'node:sqlite';

export const isoNow = () => new Date().toISOString();

export function openState(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS sites (
      site_id TEXT PRIMARY KEY,
      address TEXT NOT NULL UNIQUE,
      version INTEGER NOT NULL,
      root_hash TEXT NOT NULL,
      issued_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      unpublished INTEGER NOT NULL,
      available INTEGER NOT NULL,
      record TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS site_files (
      site_id TEXT NOT NULL REFERENCES sites(site_id),
      hash TEXT NOT NULL,
      size INTEGER NOT NULL,
      PRIMARY KEY (site_id, hash)
    ) STRICT;
    CREATE INDEX IF NOT EXISTS site_files_by_hash ON site_files (hash);
  `);
  const byID = db.prepare('SELECT record, available FROM sites WHERE site_id = ?');
  const byName = db.prepare('SELECT record FROM sites WHERE address = ? AND expires_at > ? AND available = 1 AND unpublished = 0');
  const list = db.prepare(`SELECT site_id, record FROM sites WHERE site_id > ? AND expires_at > ?
    AND (available = 1 OR unpublished = 1) ORDER BY site_id LIMIT ?`);
  const blob = db.prepare(`SELECT f.size FROM site_files f JOIN sites s ON s.site_id = f.site_id
    WHERE f.hash = ? AND s.available = 1 AND s.unpublished = 0 AND s.expires_at > ? LIMIT 1`);
  const update = db.prepare(`INSERT INTO sites VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (site_id) DO UPDATE SET address = excluded.address, version = excluded.version,
    root_hash = excluded.root_hash, issued_at = excluded.issued_at, expires_at = excluded.expires_at,
    unpublished = excluded.unpublished, available = excluded.available, record = excluded.record`);
  const deleteFiles = db.prepare('DELETE FROM site_files WHERE site_id = ?');
  const insertFile = db.prepare('INSERT OR IGNORE INTO site_files (site_id, hash, size) VALUES (?, ?, ?)');
  const markAvailable = db.prepare('UPDATE sites SET available = 1 WHERE site_id = ? AND version = ? AND root_hash = ? AND unpublished = 0');
  const getMeta = db.prepare('SELECT value FROM metadata WHERE name = ?');
  const setMeta = db.prepare('INSERT INTO metadata VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value');
  const count = db.prepare('SELECT count(*) AS count FROM sites WHERE expires_at > ? AND available = 1 AND unpublished = 0');

  return {
    close() { db.close(); },
    getMeta(name) {
      const row = getMeta.get(name);
      return row && JSON.parse(row.value);
    },
    setMeta(name, value) { setMeta.run(name, JSON.stringify(value)); },
    getSite(siteId) {
      const row = byID.get(siteId);
      return row && { record: JSON.parse(row.record), available: row.available === 1 };
    },
    resolve(address) {
      const row = byName.get(address, isoNow());
      return row && JSON.parse(row.record);
    },
    list(after, limit) {
      const rows = list.all(after, isoNow(), limit + 1);
      const page = rows.slice(0, limit);
      return { records: page.map((row) => JSON.parse(row.record)), next: rows.length > limit ? page.at(-1).site_id : null };
    },
    blobSize(hash) { return blob.get(hash, isoNow())?.size; },
    siteCount() { return count.get(isoNow()).count; },
    accept(record, ready = false) {
      const { siteId, address, version, files } = record.manifest;
      const old = this.getSite(siteId);
      if (old) {
        const previous = old.record;
        if (version < previous.manifest.version) return false;
        if (version === previous.manifest.version) {
          if (record.rootHash !== previous.rootHash) throw new Error('Conflicting signed records at the same version');
          if (previous.unpublished && !record.unpublished) return false;
          if ((previous.unpublished || !record.unpublished) && record.issuedAt <= previous.issuedAt) {
            if (ready) markAvailable.run(siteId, version, record.rootHash);
            return !previous.unpublished;
          }
          ready ||= old.available;
        }
      }
      db.exec('BEGIN IMMEDIATE');
      try {
        update.run(siteId, address, version, record.rootHash, record.issuedAt, record.expiresAt,
          Number(record.unpublished === true), Number(ready && !record.unpublished), JSON.stringify(record));
        deleteFiles.run(siteId);
        if (!record.unpublished) {
          for (const file of files) insertFile.run(siteId, file.hash, file.size);
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      return !record.unpublished;
    },
  };
}
