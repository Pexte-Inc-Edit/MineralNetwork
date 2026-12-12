import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fetchDynamicPage, parseServices } from '../../apps/mineral-browser/native-services.mjs';

const profile = JSON.parse(await readFile(process.argv[2], 'utf8'));
for (const family of [4, 6]) {
  const config = { enabled: true, services: [{ name: 'clock.free.mineral', nodeId: profile.peers[0].nodeId, port: 30049, family }] };
  const service = parseServices(config).get('clock.free.mineral');
  if (process.argv[3] === 'blocked') await assert.rejects(fetchDynamicPage(profile, service, profile), /第3階層/);
  else assert.match(await fetchDynamicPage(profile, service, profile), /MineralNetwork Dynamic Service/);
}
console.log(process.argv[3] === 'blocked' ? 'Native viewer refused tier 3 at level 5.'
  : 'Native viewer read request-time HTML over IPv4 and IPv6 WireGuard routes.');
