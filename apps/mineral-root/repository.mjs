const trustedServer = `EXISTS (
  SELECT 1 FROM nodes WHERE node_id = ? AND tier = 2 AND status = 'active' AND updated_at = ?
)`;

export class RootRepository {
  constructor(database) {
    this.db = database;
  }

  async initialize(configuration) {
    await this.db.run('INSERT OR IGNORE INTO network_configuration (id, configuration) VALUES (1, ?)', configuration);
    const row = await this.db.get('SELECT configuration FROM network_configuration WHERE id = 1');
    if (row.configuration !== configuration) throw new Error('Database belongs to a different MineralRoot configuration');
  }

  node(nodeId) {
    return this.db.get('SELECT * FROM nodes WHERE node_id = ?', nodeId);
  }

  nodes(after, limit, trusted) {
    const additionalFilter = trusted ? "AND tier = 2 AND status = 'active'" : '';
    return this.db.all(`SELECT * FROM nodes WHERE node_id > ? ${additionalFilter} ORDER BY node_id LIMIT ?`, after, limit);
  }

  registerNode(registration, encoded, updatedAt, lastSlot, maxNodes) {
    return this.db.run(
      `INSERT INTO nodes (node_id, registration, created_at, wireguard_public_key, slot, updated_at)
       SELECT ?, ?, ?, ?, CASE WHEN ? IS NULL THEN NULL ELSE COALESCE(MAX(slot), 1) + 1 END, ? FROM nodes
       HAVING COUNT(*) < ? AND (? IS NULL OR COALESCE(MAX(slot), 1) < ?)
       ON CONFLICT DO NOTHING`,
      registration.nodeId, encoded, registration.createdAt, registration.wireguardPublicKey,
      registration.wireguardPublicKey, updatedAt, maxNodes, registration.wireguardPublicKey, lastSlot,
    );
  }

  updateNode(registration, encoded, updatedAt, lastSlot, previousRegistration) {
    return this.db.run(
      `UPDATE OR IGNORE nodes
       SET registration = ?, created_at = ?, wireguard_public_key = ?, updated_at = ?,
           slot = CASE WHEN ? IS NULL THEN slot ELSE COALESCE(slot, (SELECT COALESCE(MAX(slot), 1) + 1 FROM nodes)) END
       WHERE node_id = ? AND registration = ? AND status = 'active'
         AND (? IS NULL OR slot IS NOT NULL OR (SELECT COALESCE(MAX(slot), 1) FROM nodes) < ?)`,
      encoded, registration.createdAt, registration.wireguardPublicKey, updatedAt, registration.wireguardPublicKey,
      registration.nodeId, previousRegistration, registration.wireguardPublicKey, lastSlot,
    );
  }

  setTrust(nodeId, tier, status, updatedAt, previousRegistration) {
    return this.db.run(
      `UPDATE nodes SET tier = ?, status = ?, updated_at = ?
       WHERE node_id = ? AND registration = ? AND status = 'active'`,
      tier, status, updatedAt, nodeId, previousRegistration,
    );
  }

  site(siteId) {
    return this.db.get('SELECT * FROM sites WHERE site_id = ?', siteId);
  }

  resolve(address) {
    return this.db.get('SELECT * FROM sites WHERE address = ?', address);
  }

  sites(after, limit) {
    return this.db.all('SELECT * FROM sites WHERE site_id > ? ORDER BY site_id LIMIT ?', after, limit);
  }

  registerSite(manifest, encoded, ownerSignature, rootHash, updatedAt, serverId, serverUpdatedAt) {
    return this.db.run(
      `INSERT INTO sites (site_id, address, manifest, owner_signature, owner_id, root_hash, version, updated_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ${trustedServer}
       ON CONFLICT DO NOTHING`,
      manifest.siteId, manifest.address, encoded, ownerSignature, manifest.ownerId, rootHash,
      manifest.version, updatedAt, serverId, serverUpdatedAt,
    );
  }

  updateSite(manifest, encoded, ownerSignature, rootHash, updatedAt, serverId, serverUpdatedAt) {
    return this.db.run(
      `UPDATE sites SET manifest = ?, owner_signature = ?, root_hash = ?, version = ?, unpublished = 0, updated_at = ?
       WHERE site_id = ? AND owner_id = ? AND root_hash = ? AND version = ? AND ${trustedServer}`,
      encoded, ownerSignature, rootHash, manifest.version, updatedAt, manifest.siteId, manifest.ownerId,
      manifest.previousRootHash, manifest.version - 1, serverId, serverUpdatedAt,
    );
  }

  unpublishSite(siteId, version, previousRootHash, updatedAt, serverId, serverUpdatedAt) {
    return this.db.run(
      `UPDATE sites SET unpublished = 1, updated_at = ?
       WHERE site_id = ? AND version = ? AND root_hash = ? AND unpublished = 0 AND ${trustedServer}`,
      updatedAt, siteId, version, previousRootHash, serverId, serverUpdatedAt,
    );
  }
}
