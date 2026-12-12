#!/usr/bin/env node
import { createServer } from 'node:http';
import { copyFile, readFile, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { generateIdentity, isAddress, isNetworkId, manifestHash, sha256Hex, siteIdFor } from '../../packages/mineral-protocol/index.mjs';
import { createManifest, MineralClient, signManifest } from '../../packages/mineral-sdk-ts/index.mjs';
import { createProject, decryptIdentity, encryptIdentity, lockProject, readProject, readSiteFiles, readState, writeState } from './project.mjs';

const help = `PextePublish
  pexte init <directory> <address> <network-id>
  pexte validate <directory>
  pexte build <directory>
  pexte preview <directory>
  pexte publish <directory> --origin <origin> --root-key <public-key>
  pexte update <directory> --origin <origin> --root-key <public-key>
  pexte status <directory> --origin <origin> --root-key <public-key>
  pexte unpublish <directory> --origin <origin> --root-key <public-key>
  pexte key backup <directory> <destination>

  PEXTE_KEY_PASSPHRASE encrypts and unlocks the owner's key.
  PEXTE_PUBLISH_TOKEN authenticates write requests to an approved publisher endpoint.
`;

function writeJSON(value) { process.stdout.write(`${JSON.stringify(value, null, 2)}\n`); }

async function openKey(project) {
  const box = JSON.parse(await readFile(project.keyFile, 'utf8'));
  const identity = await decryptIdentity(box, process.env.PEXTE_KEY_PASSPHRASE);
  if (identity.publicKey !== project.config.ownerPublicKey) throw new Error('Project and owner key do not match');
  return identity;
}

async function build(project, files, version = 1, previousRootHash = null) {
  return createManifest({ ...project.config, files, version, previousRootHash });
}

async function preview(project) {
  const files = await readSiteFiles(project.publicDir);
  await build(project, files);
  const byPath = new Map(files.map((file) => [`/${file.path}`, file]));
  const server = createServer((req, res) => {
    if (req.headers.host !== `127.0.0.1:${server.address().port}` || !['GET', 'HEAD'].includes(req.method)) {
      res.writeHead(403).end();
      return;
    }
    let path;
    try { path = decodeURIComponent(new URL(req.url, 'http://preview.invalid').pathname); }
    catch { res.writeHead(400).end(); return; }
    const file = byPath.get(path === '/' ? `/${project.config.entryPoint}` : path);
    if (!file) { res.writeHead(404).end(); return; }
    res.writeHead(200, { 'Content-Type': file.mimeType, 'Content-Length': file.bytes.byteLength,
      'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store',
      'Content-Security-Policy': "sandbox allow-scripts; default-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'" });
    res.end(req.method === 'HEAD' ? undefined : file.bytes);
  });
  server.listen(0, '127.0.0.1', () => process.stdout.write(`http://127.0.0.1:${server.address().port}/\n`));
  process.once('SIGINT', () => server.close());
  process.once('SIGTERM', () => server.close());
}

async function submit(project, client, action, siteId) {
  await lockProject(project, async () => {
    const identity = await openKey(project);
    const state = await readState(project);
    const files = await readSiteFiles(project.publicDir);
    let pending = state.pending;
    if (pending && pending.action !== action) throw new Error(`Retry the pending ${pending.action} operation first`);
    if (!pending) {
      const current = action === 'update' ? await client.site(siteId) : null;
      if (current && current.manifest.ownerPublicKey !== identity.publicKey) throw new Error('This key does not own the site');
      const baseHash = current?.rootHash ?? null;
      const baseVersion = current?.manifest.version ?? 0;
      if (action === 'publish' && state.lastVersion !== null) throw new Error('This project already has a publication. Use update.');
      if (state.lastVersion !== null && (baseVersion < state.lastVersion ||
          (baseVersion === state.lastVersion && state.lastHash !== baseHash))) {
        throw new Error('Server returned older or conflicting publication state');
      }
      const manifest = await build(project, files, baseVersion + 1, baseHash);
      pending = { action, submission: await signManifest(manifest, identity.privateKey) };
      await writeState(project, { ...state, pending });
    }
    const byPath = new Map(files.map((file) => [file.path, file.bytes]));
    const descriptors = pending.submission.manifest.files;
    if (byPath.size !== descriptors.length) throw new Error('Restore the file set from the pending build before retrying');
    const uploads = new Map();
    for (const file of descriptors) {
      const bytes = byPath.get(file.path);
      if (!bytes || bytes.byteLength !== file.size || await sha256Hex(bytes) !== file.hash) {
        throw new Error(`Restore the pending version of ${file.path} before retrying`);
      }
      uploads.set(file.hash, bytes);
    }
    for (const [hash, bytes] of uploads) await client.stage(hash, bytes);
    let record;
    try {
      record = await client.publish(pending.submission);
    } catch (error) {
      if (error.code !== 'STALE_MANIFEST') throw error;
      const manifest = { ...pending.submission.manifest, createdAt: new Date().toISOString() };
      pending = { action, submission: await signManifest(manifest, identity.privateKey) };
      await writeState(project, { ...state, pending });
      record = await client.publish(pending.submission);
    }
    await writeState(project, { lastHash: record.rootHash, lastVersion: record.manifest.version, pending: null });
    writeJSON({ siteId, address: record.manifest.address, version: record.manifest.version, rootHash: record.rootHash });
  });
}

async function run(args) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: {
    origin: { type: 'string' }, 'root-key': { type: 'string' }, help: { type: 'boolean', short: 'h' },
  } });
  const [action, directory, address, networkId] = positionals;
  if (!action || action === 'help' || values.help) { process.stdout.write(help); return; }
  if (action === 'key' && directory === 'backup' && address && networkId) {
    const project = await readProject(resolve(address));
    await copyFile(project.keyFile, networkId, constants.COPYFILE_EXCL);
    process.stdout.write('Encrypted owner key copied. Keep its passphrase separately.\n');
    return;
  }
  if (!directory) throw new Error('A project directory is required');
  if (action === 'init') {
    if (!isAddress(address) || !isNetworkId(networkId)) throw new Error('Provide a valid internal address and network ID');
    const identity = await generateIdentity();
    const encrypted = await encryptIdentity(identity, process.env.PEXTE_KEY_PASSPHRASE);
    await createProject(resolve(directory), { address, networkId, ownerPublicKey: identity.publicKey,
      entryPoint: 'index.html', redistribution: false, license: 'UNLICENSED' }, encrypted);
    process.stdout.write(`${identity.id}\n`);
    return;
  }
  const project = await readProject(resolve(directory));
  if (action === 'preview') { await preview(project); return; }
  if (action === 'build' || action === 'validate') {
    const state = await readState(project);
    const manifest = await build(project, await readSiteFiles(project.publicDir), (state.lastVersion ?? 0) + 1, state.lastHash);
    const rootHash = await manifestHash(manifest);
    if (action === 'build') await writeFile(join(project.metadata, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
    writeJSON({ address: manifest.address, files: manifest.files.length, rootHash });
    return;
  }
  if (!['publish', 'update', 'status', 'unpublish'].includes(action)) throw new Error(`Unknown command: ${action}`);
  if (!values.origin || !values['root-key']) throw new Error('Pass --origin and the independently trusted --root-key');
  if (action !== 'status' && !process.env.PEXTE_PUBLISH_TOKEN) throw new Error('Set PEXTE_PUBLISH_TOKEN for write operations');
  const { networkId: projectNetwork, address: siteAddress } = project.config;
  const siteId = await siteIdFor(projectNetwork, siteAddress);
  const client = new MineralClient({ origin: values.origin, networkId: projectNetwork,
    rootPublicKey: values['root-key'], token: process.env.PEXTE_PUBLISH_TOKEN });
  await client.getServerLease();
  if (action === 'status') { writeJSON(await client.site(siteId)); return; }
  if (action === 'publish' || action === 'update') { await submit(project, client, action, siteId); return; }
  await lockProject(project, async () => {
    const state = await readState(project);
    if (state.pending) throw new Error(`Retry the pending ${state.pending.action} operation first`);
    const identity = await openKey(project);
    const current = await client.site(siteId);
    if (current.manifest.ownerPublicKey !== identity.publicKey) throw new Error('This key does not own the site');
    if (state.lastVersion !== null && (current.manifest.version < state.lastVersion ||
        (current.manifest.version === state.lastVersion && current.rootHash !== state.lastHash))) {
      throw new Error('Server returned older or conflicting publication state');
    }
    const record = current.unpublished ? current : await client.unpublish(current, identity.privateKey);
    await writeState(project, { lastHash: record.rootHash, lastVersion: record.manifest.version, pending: null });
    writeJSON({ siteId, version: record.manifest.version, unpublished: true });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  run(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  });
}
