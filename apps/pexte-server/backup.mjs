import { createHash } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import { copyFile, lstat, mkdir, open, readFile, readdir, unlink, writeFile } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

const digestPattern = /^[a-f0-9]{64}$/u;
const inventory = 'inventory.sqlite';
const manifestFile = 'snapshot.json';

function requireSeparate(source, destination) {
  const difference = relative(source, destination);
  if (difference === '' || (!isAbsolute(difference) && difference !== '..' && !difference.startsWith(`..${sep}`))) {
    throw new Error('Destination must be a new directory outside the source directory');
  }
}

async function fingerprint(file) {
  const info = await lstat(file);
  if (!info.isFile()) throw new Error('Snapshot requires regular files');
  const hash = createHash('sha256');
  let size = 0;
  for await (const bytes of createReadStream(file)) {
    size += bytes.byteLength;
    hash.update(bytes);
  }
  return { size, hash: hash.digest('hex') };
}

function checkInventory(path) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const result = db.prepare('PRAGMA quick_check').all();
    if (result.length !== 1 || Object.values(result[0])[0] !== 'ok') throw new Error('Snapshot inventory failed its integrity check');
    db.prepare('SELECT site_id FROM sites LIMIT 1').get();
    db.prepare('SELECT name FROM metadata LIMIT 1').get();
  } finally { db.close(); }
}

async function takeLock(directory, label) {
  const path = join(directory, 'server.lock');
  const handle = await open(path, 'wx', 0o600);
  try { await handle.writeFile(`${process.pid} ${label}\n`); }
  catch (error) {
    await handle.close();
    await unlink(path);
    throw error;
  }
  return async (remove) => {
    await handle.close();
    if (remove) await unlink(path);
  };
}

export async function snapshotPexte(sourcePath, destinationPath) {
  const source = resolve(sourcePath);
  const destination = resolve(destinationPath);
  requireSeparate(source, destination);
  const unlock = await takeLock(source, 'snapshot');
  try {
    await mkdir(destination, { mode: 0o700 });
    await mkdir(join(destination, 'blobs'), { mode: 0o700 });
    const sourceDB = join(source, inventory);
    if (!(await lstat(sourceDB)).isFile()) throw new Error('Source inventory must be a regular file');
    const db = new DatabaseSync(sourceDB, { readOnly: true });
    try { db.prepare('VACUUM INTO ?').run(join(destination, inventory)); }
    finally { db.close(); }
    checkInventory(join(destination, inventory));
    const files = [{ path: inventory, ...await fingerprint(join(destination, inventory)) }];
    for (const name of (await readdir(join(source, 'blobs'))).sort()) {
      if (!digestPattern.test(name)) continue;
      const from = join(source, 'blobs', name);
      if (!(await lstat(from)).isFile()) throw new Error('Source blob must be a regular file');
      const path = `blobs/${name}`;
      const to = join(destination, 'blobs', name);
      await copyFile(from, to, constants.COPYFILE_EXCL);
      const fingerprinted = await fingerprint(to);
      if (fingerprinted.hash !== name) throw new Error(`Snapshot contains a damaged blob: ${name}`);
      files.push({ path, ...fingerprinted });
    }
    await writeFile(join(destination, manifestFile), `${JSON.stringify({ version: 1, files }, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    return { files: files.length };
  } finally { await unlock(true); }
}

function validateManifest(snapshot) {
  if (snapshot?.version !== 1 || !Array.isArray(snapshot.files) || snapshot.files.length === 0) throw new Error('Invalid snapshot manifest');
  const paths = new Set();
  for (const item of snapshot.files) {
    const blob = /^blobs\/([a-f0-9]{64})$/u.exec(item.path);
    if (!(item.path === inventory || (blob && item.hash === blob[1])) || !digestPattern.test(item.hash)
      || !Number.isSafeInteger(item.size) || item.size < 0 || paths.has(item.path)) throw new Error('Invalid snapshot file entry');
    paths.add(item.path);
  }
  if (!paths.has(inventory)) throw new Error('Snapshot is missing the inventory');
}

export async function restorePexte(sourcePath, destinationPath) {
  const source = resolve(sourcePath);
  const destination = resolve(destinationPath);
  requireSeparate(source, destination);
  const snapshot = JSON.parse(await readFile(join(source, manifestFile), 'utf8'));
  validateManifest(snapshot);
  await mkdir(destination, { mode: 0o700 });
  const unlock = await takeLock(destination, 'restore-in-progress');
  let ready = false;
  try {
    await mkdir(join(destination, 'blobs'), { mode: 0o700 });
    for (const item of snapshot.files) {
      const from = join(source, item.path);
      if (!(await lstat(from)).isFile()) throw new Error('Snapshot requires regular files');
      const to = join(destination, item.path);
      await copyFile(from, to, constants.COPYFILE_EXCL);
      const copied = await fingerprint(to);
      if (copied.size !== item.size || copied.hash !== item.hash) throw new Error(`Snapshot file did not pass verification: ${item.path}`);
    }
    checkInventory(join(destination, inventory));
    ready = true;
    return { files: snapshot.files.length };
  } finally { await unlock(ready); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [command, source, destination] = process.argv.slice(2);
  const action = { snapshot: snapshotPexte, restore: restorePexte }[command];
  if (!action || !source || !destination) {
    process.stderr.write('Usage: backup.mjs snapshot|restore <source-dir> <new-destination-dir>\n');
    process.exitCode = 1;
  } else {
    action(source, destination).then((result) => process.stdout.write(`${JSON.stringify(result)}\n`)).catch((error) => {
      process.stderr.write(`${error.message}\n`);
      process.exitCode = 1;
    });
  }
}
