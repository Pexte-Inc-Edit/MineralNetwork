const firstHandshakeTimeout = 8000;
const staleHandshakeInterval = 185_000;

export function createFallbackMonitor(links, wireGuard, startedAt = Date.now()) {
  if (!links?.fallback.length) return () => {};
  const paths = links.fallback.map((path) => ({ ...path, active: 'direct', changedAt: startedAt }));
  let lastPoll = 0;
  return (now = Date.now()) => {
    if (now - lastPoll < 1000) return;
    lastPoll = now;
    const handshakes = wireGuard.handshakes();
    const relayReady = links.isReady();
    for (const path of paths) {
      const latest = (handshakes.get(path.publicKey) ?? 0) * 1000;
      let next = path.active;
      if (path.active === 'relay' && !relayReady) next = 'direct';
      if (path.active === 'direct' && relayReady && (
        latest < path.changedAt - 1000
          ? now - path.changedAt >= firstHandshakeTimeout
          : now - latest >= staleHandshakeInterval
      )) next = 'relay';
      if (next !== path.active) {
        wireGuard.setEndpoint(path.publicKey, path[next], next === 'relay' ? 0 : 25);
        path.active = next;
        path.changedAt = now;
      }
    }
  };
}
