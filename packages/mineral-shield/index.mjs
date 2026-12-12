export const levelNames = Object.freeze(['', 'FREE', 'P2P FIRST', 'BALANCED', 'TRUST FIRST', 'STRICT']);

export function orderSources(sources, level, latency = new Map()) {
  if (!Number.isInteger(level) || level < 1 || level > 5) throw new Error('Invalid security level');
  const preferred = level < 3 ? 3 : level > 3 ? 2 : 0;
  return sources.filter(({ tier }) => (tier === 2 || tier === 3)
    && (level !== 1 || tier === 3) && (level !== 5 || tier === 2))
    .sort((left, right) => {
      const priority = Number(right.tier === preferred) - Number(left.tier === preferred);
      if (priority) return priority;
      return (latency.get(left.endpoint) ?? Number.MAX_SAFE_INTEGER)
        - (latency.get(right.endpoint) ?? Number.MAX_SAFE_INTEGER);
    });
}

export function checkHighWater(record, previous) {
  if (!previous) return;
  const version = record.manifest.version;
  if (version < previous.version || (version === previous.version && record.rootHash !== previous.rootHash)
    || (version === previous.version && previous.unpublished && !record.unpublished)
    || (version === previous.version + 1 && record.manifest.previousRootHash !== previous.rootHash)) {
    throw new Error('既に検証した版と一致しません。');
  }
}
