import { createCipheriv, createDecipheriv, randomBytes, randomUUID, scrypt } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readFile, readdir, rename, unlink, writeFile } from 'node:fs/promises';
import { extname, join, relative, sep } from 'node:path';
import { promisify } from 'node:util';
import { isAssetPath, MAX_FILE_SIZE, MAX_SITE_FILES, MAX_SITE_SIZE } from '../../packages/mineral-protocol/index.mjs';

const derive = promisify(scrypt);
const scryptOptions = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const mimeByExtension = new Map(Object.entries({
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.json': 'application/json',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp',
  '.gif': 'image/gif', '.ico': 'image/x-icon', '.avif': 'image/avif', '.woff': 'font/woff', '.woff2': 'font/woff2',
  '.ttf': 'font/ttf', '.otf': 'font/otf', '.mp4': 'video/mp4', '.webm': 'video/webm', '.mp3': 'audio/mpeg',
  '.ogg': 'audio/ogg', '.wav': 'audio/wav', '.pdf': 'application/pdf', '.wasm': 'application/wasm',
}));

export async function readSiteFiles(directory) {
  const files = [];
  let total = 0;
  async function walk(current, depth) {
    if (depth > 32) throw new Error('Site directory nesting exceeds its limit');
    for (const entry of await readdir(current, { withFileTypes: true })) {
      const location = join(current, entry.name);
      if (entry.isDirectory() && !entry.name.startsWith('.')) {
        await walk(location, depth + 1);
        continue;
      }
      if (!entry.isFile() || entry.name.startsWith('.')) throw new Error(`Only standard, visible files can be published: ${entry.name}`);
      const path = relative(directory, location).split(sep).join('/');
      if (!isAssetPath(path) || files.length >= MAX_SITE_FILES) throw new Error(`Invalid site path or file count: ${path}`);
      const file = await open(location, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      try {
        const info = await file.stat();
        if (!info.isFile() || info.size > MAX_FILE_SIZE || total + info.size > MAX_SITE_SIZE) {
          throw new Error(`The site exceeds a file size limit: ${path}`);
        }
        const bytes = Buffer.alloc(info.size);
        let offset = 0;
        while (offset < bytes.length) {
          const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, null);
          if (bytesRead === 0) break;
          offset += bytesRead;
        }
        const extra = await file.read(Buffer.alloc(1), 0, 1, null);
        if (offset !== bytes.length || extra.bytesRead !== 0) throw new Error(`File was edited during build: ${path}`);
        total += bytes.length;
        files.push({ path, bytes, mimeType: mimeByExtension.get(extname(path).toLowerCase()) ?? 'application/octet-stream' });
      } finally { await file.close(); }
    }
  }
  const root = await lstat(directory);
  if (!root.isDirectory() || root.isSymbolicLink()) throw new Error('Site content must be in a standalone directory');
  await walk(directory, 0);
  return files;
}

function passphraseBytes(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length < 12 || passphrase.length > 1024) {
    throw new Error('Set PEXTE_KEY_PASSPHRASE to a passphrase of at least 12 characters');
  }
  return Buffer.from(passphrase, 'utf8');
}

export async function encryptIdentity(identity, passphrase) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await derive(passphraseBytes(passphrase), salt, 32, scryptOptions);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from('MineralNetwork PextePublish Ed25519 v1'));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(identity), 'utf8'), cipher.final()]);
  return { version: 1, salt: salt.toString('base64url'), iv: iv.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url'), ciphertext: ciphertext.toString('base64url') };
}

export async function decryptIdentity(box, passphrase) {
  if (box.version !== 1 || typeof box.ciphertext !== 'string' || box.ciphertext.length > 1024) throw new Error('Invalid encrypted key');
  const salt = Buffer.from(box.salt, 'base64url');
  const iv = Buffer.from(box.iv, 'base64url');
  const tag = Buffer.from(box.tag, 'base64url');
  if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16) throw new Error('Invalid encrypted key');
  const key = await derive(passphraseBytes(passphrase), salt, 32, scryptOptions);
  const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  decipher.setAAD(Buffer.from('MineralNetwork PextePublish Ed25519 v1'));
  decipher.setAuthTag(tag);
  const bytes = Buffer.concat([decipher.update(Buffer.from(box.ciphertext, 'base64url')), decipher.final()]);
  return JSON.parse(bytes.toString('utf8'));
}

export async function readProject(directory) {
  const metadata = join(directory, '.pexte');
  const config = JSON.parse(await readFile(join(metadata, 'project.json'), 'utf8'));
  return { metadata, config, publicDir: join(directory, 'public'), keyFile: join(metadata, 'key.enc.json'),
    statePath: join(metadata, 'state.json') };
}

export async function createProject(directory, config, encryptedKey) {
  await mkdir(directory, { recursive: true });
  const metadata = join(directory, '.pexte');
  await mkdir(metadata, { mode: 0o700 });
  await writeFile(join(metadata, 'key.enc.json'), `${JSON.stringify(encryptedKey)}\n`, { mode: 0o600, flag: 'wx' });
  await writeFile(join(metadata, 'project.json'), `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  const content = join(directory, 'public');
  await mkdir(content, { recursive: true });
  const title = config.address;
  const template = `<!doctype html>\n<html lang="ja">\n<meta charset="utf-8">\n<title>${title}</title>\n<h1>${title}</h1>\n<p>MineralNetwork へようこそ。</p>\n</html>\n`;
  await writeFile(join(content, 'index.html'), template, { flag: 'wx' }).catch((error) => {
    if (error.code !== 'EEXIST') throw error;
  });
}

export async function readState(project) {
  try { return JSON.parse(await readFile(project.statePath, 'utf8')); }
  catch (error) {
    if (error.code === 'ENOENT') return { lastHash: null, lastVersion: null, pending: null };
    throw error;
  }
}

export async function writeState(project, state) {
  const temporary = `${project.statePath}.${randomUUID()}.tmp`;
  const handle = await open(temporary, 'wx', 0o600);
  try {
    await handle.writeFile(`${JSON.stringify(state, null, 2)}\n`);
    await handle.sync();
  } finally { await handle.close(); }
  await rename(temporary, project.statePath);
}

export async function lockProject(project, operation) {
  const path = join(project.metadata, 'publish.lock');
  const lock = await open(path, 'wx', 0o600);
  try {
    await lock.writeFile(`${process.pid}\n`);
    return await operation();
  } finally {
    await lock.close();
    await unlink(path);
  }
}
