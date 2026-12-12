import { lstatSync, readFileSync } from 'node:fs';
import { unprotectUserSecret } from './windows.mjs';

export function readClientIdentity(path) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.size > 16_384) throw new Error('Invalid or oversized identity file');
  if (process.platform !== 'win32' && (stat.mode & 0o077)) {
    throw new Error('The identity file must permit owner access only');
  }
  const identity = JSON.parse(readFileSync(path, 'utf8'));
  if (process.platform === 'win32') {
    if (typeof identity.dpapi !== 'string') throw new Error('This identity is missing its DPAPI protection');
    return unprotectUserSecret(identity.dpapi);
  }
  return identity;
}
