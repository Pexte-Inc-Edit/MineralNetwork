import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { parseArgs } from 'node:util';
import { publicConfig, viewerPath, webFiles } from './web-files.mjs';

const { values } = parseArgs({ options: { config: { type: 'string' }, out: { type: 'string', default: 'dist/pages' } } });
const config = values.config ? await publicConfig(JSON.parse(await readFile(values.config, 'utf8'))) : null;

for (const name of webFiles) {
  const destination = join(values.out, name);
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(new URL(`../${name}`, import.meta.url), destination);
}
await writeFile(join(values.out, '.nojekyll'), '');
await writeFile(join(values.out, 'index.html'), `<!doctype html><html lang="ja"><meta charset="utf-8"><title>MineralBrowser</title><meta http-equiv="refresh" content="0; url=.${viewerPath}"><a href=".${viewerPath}">MineralBrowser を開く</a></html>\n`);
await writeFile(join(values.out, viewerPath.slice(1), 'network.json'), `${JSON.stringify(config, null, 2)}\n`);
console.log(`MineralBrowser Web を ${values.out} に出力しました${config ? '。' : '。接続設定は --config で指定できます。'}`);
