import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const { version } = JSON.parse(await readFile('package.json', 'utf8'));
const roots = ['apps/pexte-server', 'apps/pexte-server-manager', 'packages/mineral-protocol',
  'packages/mineral-storage', 'packages/mineral-sdk-ts', 'packages/mineral-sdk-go', 'tools/pexte-publish', 'infrastructure/docker'];
const allowed = /(?:\.(?:mjs|go|m?ts|md|css|html|sql|yaml)|\/go\.mod|\/Dockerfile)$/;
const files = ['LICENSES/README.md', 'PROTOCOL.md'];

async function add(path) {
  for (const entry of await readdir(path, { withFileTypes: true })) {
    const name = `${path}/${entry.name}`;
    if (entry.name === 'testdata' || entry.name === 'generate-test-vector.mjs' || entry.name.startsWith('.')) continue;
    if (entry.isDirectory()) await add(name);
    else if (entry.isFile() && allowed.test(name) && !/\.test\.mjs$|_test\.go$/.test(name)) files.push(name);
  }
}

for (const root of roots) await add(root);
await mkdir('dist', { recursive: true });
const filename = `pexte-server-${version}-source.tar.gz`;
const archive = join('dist', filename);
const result = spawnSync('tar', ['-czf', archive, ...files.sort()], { stdio: 'inherit' });
if (result.error) throw result.error;
if (result.status !== 0) throw new Error(`tar exited with ${result.status}`);
const sha256 = createHash('sha256');
for await (const chunk of createReadStream(archive)) sha256.update(chunk);
await writeFile(`${archive}.sha256`, `${sha256.digest('hex')}  ${filename}\n`);
console.log(archive);
