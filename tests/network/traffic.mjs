import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { connect, createServer } from 'node:net';
import { once } from 'node:events';
import { createExampleService } from '../../examples/dynamic-service/server.mjs';

const hosts = ['100.109.0.3', 'fd42:f1bf:3c10:1::3'];
const message = Buffer.from('MineralNetwork TCP and UDP acceptance test');
const port = 30047;
const blockedPort = 30048;

if (process.argv[2] === 'serve') {
  const tcpServers = [];
  const udpServers = [];
  for (const host of hosts) {
    const service = createExampleService();
    tcpServers.push(service);
    service.listen(30049, host);
    await once(service, 'listening');
    for (const localPort of [port, blockedPort]) {
      const server = createServer((socket) => {
        socket.on('error', () => socket.destroy());
        socket.pipe(socket);
      });
      tcpServers.push(server);
      server.listen(localPort, host);
      await once(server, 'listening');
    }
    const server = createSocket(host.includes(':') ? 'udp6' : 'udp4');
    udpServers.push(server);
    server.on('message', (data, remote) => server.send(data, remote.port, remote.address));
    server.bind(port, host);
    await once(server, 'listening');
  }
  console.log('ready');
  process.on('SIGTERM', () => {
    for (const server of tcpServers) server.close();
    for (const server of udpServers) server.close();
  });
} else {
  function tcpRoundTrip(host, remotePort, timeout) {
    return new Promise((resolve, reject) => {
      const socket = connect(remotePort, host);
      const chunks = [];
      socket.setTimeout(timeout, () => {
        const stage = socket.connecting ? 'connect' : 'echo';
        socket.destroy(new Error(`TCP ${stage} timed out for [${host}]:${remotePort}`));
      });
      socket.once('error', reject);
      socket.once('connect', () => socket.end(message));
      socket.on('data', (data) => chunks.push(data));
      socket.once('end', () => resolve(Buffer.concat(chunks)));
    });
  }
  for (const host of hosts) {
    assert.deepEqual(await tcpRoundTrip(host, port, 12_000), message);
    await assert.rejects(tcpRoundTrip(host, blockedPort, 1200));
    const client = createSocket(host.includes(':') ? 'udp6' : 'udp4');
    try {
      const reply = await new Promise((resolve, reject) => {
        const timeout = setTimeout(() => reject(new Error('UDP timed out')), 5000);
        client.once('error', (err) => { clearTimeout(timeout); reject(err); });
        client.once('message', (data) => { clearTimeout(timeout); resolve(data); });
        client.send(message, port, host, (err) => {
          if (err) { clearTimeout(timeout); reject(err); }
        });
      });
      assert.deepEqual(reply, message);
    } finally {
      client.close();
    }
  }
  console.log('IPv4 TCP, IPv6 TCP, IPv4 UDP and IPv6 UDP echoes passed. Blocked inbound TCP ports stayed blocked.');
}
