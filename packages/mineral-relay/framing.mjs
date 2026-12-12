const maxPacket = 2048;
export const jsonFrame = 1;
export const tunnelFrame = 2;

export function sendFrame(socket, type, bytes) {
  if (socket.destroyed || bytes.length > maxPacket || socket.writableLength > 65_536) return false;
  const header = Buffer.alloc(3);
  header[0] = type;
  header.writeUInt16BE(bytes.length, 1);
  socket.write(Buffer.concat([header, bytes]));
  return true;
}

export function sendJson(socket, body) {
  return sendFrame(socket, jsonFrame, Buffer.from(JSON.stringify(body)));
}

export function frames(socket, onFrame) {
  let pending = Buffer.alloc(0);
  let work = Promise.resolve();
  let queued = 0;
  socket.on('data', (bytes) => {
    if (pending.length + bytes.length > 65_536) return socket.destroy();
    pending = Buffer.concat([pending, bytes]);
    while (pending.length >= 3) {
      const length = pending.readUInt16BE(1);
      if (length < 1 || length > maxPacket) return socket.destroy();
      if (pending.length < length + 3) return;
      const type = pending[0];
      const frame = pending.subarray(3, length + 3);
      pending = pending.subarray(length + 3);
      if (++queued > 128) return socket.destroy();
      work = work.then(async () => {
        if (!socket.destroyed) await onFrame(type, frame);
        queued -= 1;
      }).catch(() => socket.destroy());
    }
  });
}

export function isTunnelDatagram(buffer) {
  if (buffer.length < 32 || buffer.length > 1420) return false;
  const type = buffer.readUInt32LE();
  return (type === 1 && buffer.length === 148) || (type === 2 && buffer.length === 92) ||
    (type === 3 && buffer.length === 64) || (type === 4 && buffer.length % 16 === 0);
}

export const nodeIdPattern = /^[a-f0-9]{64}$/;
export const randomNoncePattern = /^[a-f0-9]{48}$/;
