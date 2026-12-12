import { readFile, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { parseArgs } from 'node:util';
import { publicConfig, startLocalViewer, viewerPath } from '../../scripts/web-files.mjs';
import { createNativeServices, parseServices } from './native-services.mjs';

const { values } = parseArgs({ options: { config: { type: 'string' }, browser: { type: 'string' },
  'vpn-profile': { type: 'string' }, services: { type: 'string' },
  profile: { type: 'string', default: '.mineral/browser-profile' }, 'allow-local': { type: 'boolean', default: false } } });
if (!values.config || !values.browser || Boolean(values['vpn-profile']) !== Boolean(values.services)) {
  throw new Error('Usage: node desktop.mjs --config <network.json> --browser <executable> [--vpn-profile <vpn.json> --services <services.json>]');
}

const load = async () => publicConfig(JSON.parse(await readFile(values.config, 'utf8')), { local: values['allow-local'] });
const trust = await load();
const readProfile = async () => JSON.parse(await readFile(values['vpn-profile'], 'utf8'));
const extension = values.services ? createNativeServices(readProfile,
  parseServices(JSON.parse(await readFile(values.services, 'utf8'))), trust) : null;
const profile = resolve(values.profile);
await mkdir(profile, { recursive: true });
const server = startLocalViewer(load, extension);
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const application = `http://127.0.0.1:${server.address().port}${extension?.launchPath ?? viewerPath}`;
const child = spawn(values.browser, [`--app=${application}`, `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check'], { stdio: 'ignore' });
child.once('error', (error) => { console.error(error.message); process.exitCode = 1; server.close(); });
child.once('exit', () => server.close());
process.once('SIGINT', () => { child.kill(); server.close(); });
process.once('SIGTERM', () => { child.kill(); server.close(); });
