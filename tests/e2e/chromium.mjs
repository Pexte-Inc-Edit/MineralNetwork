import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

export async function launchChromium(executable, profile) {
  const args = ['--headless=new', '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
    '--disable-background-networking', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check'];
  const child = spawn(executable, [...args, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
  let output = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (data) => { output = (output + data).slice(-8192); });
  let launchError;
  child.on('error', (error) => { launchError = error; });

  const running = () => child.pid && child.exitCode === null && child.signalCode === null;
  async function close() {
    if (!running()) return;
    const exited = once(child, 'exit');
    child.kill();
    await exited;
  }

  function startupError(message) {
    const details = output.trim();
    return new Error(details ? `${message}\n${details}` : message);
  }

  try {
    const deadline = Date.now() + 20_000;
    while (Date.now() < deadline) {
      if (launchError) throw launchError;
      if (child.exitCode !== null || child.signalCode !== null) {
        throw startupError(`Chromium exited before its debugger was available (${child.exitCode ?? child.signalCode})`);
      }
      let port = output.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//)?.[1];
      if (!port) {
        try { port = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0].trim(); }
        catch (error) { if (!['ENOENT', 'EBUSY'].includes(error.code)) throw error; }
      }
      if (/^\d{1,5}$/.test(port ?? '') && Number(port) > 0 && Number(port) <= 65535) return { port, close };
      await delay(100);
    }
    throw startupError('Timed out waiting for Chromium debugging port');
  } catch (error) {
    await close();
    throw error;
  }
}
