import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const ignored = new Set(['.git', '.mineral', 'dist', 'node_modules']);

async function checkDirectory(path) {
  for (const entry of await readdir(path, { withFileTypes: true })) {
    if (ignored.has(entry.name)) continue;
    const fullPath = join(path, entry.name);
    if (entry.isDirectory()) await checkDirectory(fullPath);
    else if (/\.[cm]?js$/.test(entry.name)) {
      const result = spawnSync(process.execPath, ['--check', fullPath], { stdio: 'inherit' });
      if (result.status !== 0) process.exitCode = 1;
    }
  }
}

await checkDirectory('.');
