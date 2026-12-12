CREATE TABLE IF NOT EXISTS network_configuration (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  configuration TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
  node_id TEXT PRIMARY KEY,
  registration TEXT NOT NULL,
  created_at TEXT NOT NULL,
  wireguard_public_key TEXT UNIQUE,
  slot INTEGER UNIQUE CHECK (slot IS NULL OR slot > 1),
  tier INTEGER NOT NULL DEFAULT 3 CHECK (tier IN (2, 3)),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
  site_id TEXT PRIMARY KEY,
  address TEXT UNIQUE NOT NULL,
  manifest TEXT NOT NULL,
  owner_signature TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  root_hash TEXT NOT NULL,
  version INTEGER NOT NULL CHECK (version > 0),
  unpublished INTEGER NOT NULL DEFAULT 0 CHECK (unpublished IN (0, 1)),
  updated_at INTEGER NOT NULL
);
