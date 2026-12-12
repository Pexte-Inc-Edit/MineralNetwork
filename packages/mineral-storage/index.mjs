import { createHash, randomUUID } from 'node:crypto';
import { link, mkdir, open, readdir, rename, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';

const hashPattern = /^[a-f0-9]{64}$/u;

export class StorageError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function blobPath(directory, hash) {
  if (typeof hash !== 'string' || !hashPattern.test(hash)) {
    throw new StorageError('INVALID_HASH', 'Blob ID must be a lowercase SHA-256 digest');
  }
  return join(directory, hash);
}

/** Local implementation of the content store's put/read contract. */
export class FileContentStore {
  #directory;
  #limit;
  #maxBlobBytes;
  #used = 0;
  #reserved = 0;
  #sizes = new Map();
  #pending = new Set();

  constructor(directory, { maxStorageBytes, maxBlobBytes }) {
    this.#directory = directory;
    this.#limit = maxStorageBytes;
    this.#maxBlobBytes = maxBlobBytes;
  }

  async initialize() {
    await mkdir(this.#directory, { recursive: true, mode: 0o700 });
    for (const name of await readdir(this.#directory, { withFileTypes: true })) {
      if (name.isFile() && name.name.startsWith('.incoming-')) {
        await unlink(join(this.#directory, name.name));
      }
      if (name.isFile() && hashPattern.test(name.name)) {
        const { size } = await stat(blobPath(this.#directory, name.name));
        this.#used += size;
        this.#sizes.set(name.name, size);
      }
    }
    return this;
  }

  get bytesUsed() { return this.#used; }

  get count() { return this.#sizes.size; }

  async read(hash, expectedSize = undefined) {
    const location = blobPath(this.#directory, hash);
    let handle;
    try {
      handle = await open(location, 'r');
      const { size } = await handle.stat();
      if (size > this.#maxBlobBytes || (expectedSize !== undefined && size !== expectedSize)) {
        throw new StorageError('CORRUPT_BLOB', 'Stored blob length differs from its manifest');
      }
      const bytes = Buffer.alloc(size);
      let offset = 0;
      while (offset < size) {
        const { bytesRead } = await handle.read(bytes, offset, size - offset, null);
        if (bytesRead === 0) break;
        offset += bytesRead;
      }
      const extra = await handle.read(Buffer.alloc(1), 0, 1, null);
      if (offset !== size || extra.bytesRead !== 0 || createHash('sha256').update(bytes).digest('hex') !== hash) {
        throw new StorageError('CORRUPT_BLOB', 'Stored blob does not match its digest');
      }
      return bytes;
    } catch (error) {
      if (error.code === 'ENOENT') throw new StorageError('MISSING_BLOB', 'Blob is missing');
      throw error;
    } finally {
      await handle?.close();
    }
  }

  async has(hash, expectedSize) {
    try {
      await this.read(hash, expectedSize);
      return true;
    } catch (error) {
      if (['MISSING_BLOB', 'CORRUPT_BLOB'].includes(error.code)) return false;
      throw error;
    }
  }

  async put(hash, input, expectedSize) {
    const destination = blobPath(this.#directory, hash);
    if (!Number.isSafeInteger(expectedSize) || expectedSize < 0 || expectedSize > this.#maxBlobBytes) {
      throw new StorageError('BLOB_LIMIT', 'Blob length is outside the allowed range');
    }
    if (this.#pending.has(hash)) throw new StorageError('BLOB_BUSY', 'Blob is being stored');
    if (this.#used + this.#reserved + expectedSize > this.#limit) {
      throw new StorageError('STORAGE_LIMIT', 'Content store quota exceeded');
    }
    this.#pending.add(hash);
    this.#reserved += expectedSize;
    const temporary = join(this.#directory, `.incoming-${randomUUID()}`);
    try {
      const handle = await open(temporary, 'wx', 0o600);
      try {
        const digest = createHash('sha256');
        let size = 0;
        for await (const chunk of input) {
          size += chunk.byteLength;
          if (size > expectedSize) throw new StorageError('INVALID_BLOB', 'Blob exceeds its declared length');
          digest.update(chunk);
          let offset = 0;
          while (offset < chunk.byteLength) {
            const { bytesWritten } = await handle.write(chunk, offset, chunk.byteLength - offset);
            if (bytesWritten === 0) throw new Error('Content store could not write the blob');
            offset += bytesWritten;
          }
        }
        if (size !== expectedSize || digest.digest('hex') !== hash) {
          throw new StorageError('INVALID_BLOB', 'Blob length or digest differs from its declaration');
        }
        await handle.sync();
      } finally {
        await handle.close();
      }
      try {
        await link(temporary, destination);
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
        if (!(await this.has(hash, expectedSize))) await rename(temporary, destination);
      }
      this.#used += expectedSize - (this.#sizes.get(hash) ?? 0);
      this.#sizes.set(hash, expectedSize);
      // Windows does not expose directory fsync through Node.
      if (process.platform !== 'win32') {
        const handle = await open(this.#directory, 'r');
        try { await handle.sync(); } finally { await handle.close(); }
      }
    } finally {
      this.#pending.delete(hash);
      this.#reserved -= expectedSize;
      await unlink(temporary).catch((error) => {
        if (error.code !== 'ENOENT') throw error;
      });
    }
  }
}
