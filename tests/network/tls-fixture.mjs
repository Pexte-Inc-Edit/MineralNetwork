import { execFileSync } from 'node:child_process';
import { existsSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

function openssl() {
  if (process.env.MINERAL_TEST_OPENSSL) return process.env.MINERAL_TEST_OPENSSL;
  if (process.platform === 'win32') {
    const gitExecPath = execFileSync('git', ['--exec-path'], { encoding: 'utf8', windowsHide: true }).trim();
    const bundled = resolve(gitExecPath, '../../bin/openssl.exe');
    if (existsSync(bundled)) return bundled;
  }
  return 'openssl';
}

export function createRelayTlsFiles(directory) {
  const config = join(directory, 'openssl.cnf');
  const cert = join(directory, 'relay-cert.pem');
  const key = join(directory, 'relay-key.pem');
  writeFileSync(config, '[req]\ndistinguished_name = dn\n[dn]\n', { mode: 0o600, flag: 'wx' });
  execFileSync(openssl(), ['req', '-config', config, '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-noenc', '-days', '1', '-subj', '/CN=MineralNetwork relay test',
    '-addext', 'subjectAltName=IP:127.0.0.1,IP:10.200.1.1,IP:10.200.2.1', '-keyout', key, '-out', cert],
  { stdio: 'pipe', windowsHide: true });
  return { cert, key };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  createRelayTlsFiles(process.argv[2]);
}
