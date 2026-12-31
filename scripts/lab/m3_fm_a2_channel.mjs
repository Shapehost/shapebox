import {Socket} from 'node:net';
import {observeA2Exchange} from './m3_fm_a2_exchange.mjs';

// A trusted supervisor passes each side of a fresh local stream socket as
// descriptor 3. No listener, cookie, CLI profile or target discovery.
export async function observeA2OnSocket(page, request) {
  let socket, limit;
  try {
    socket = new Socket({fd: 3, readable: true, writable: true});
    socket.on('error', () => socket.destroy());
    if (socket.remoteAddress || socket.localAddress || socket.connecting) throw Error();
    limit = setTimeout(() => socket.destroy(), 125000);
    const input = socket[Symbol.asyncIterator]();
    return await observeA2Exchange(page, request, {
      async receive() {
        let line = Buffer.alloc(0);
        // A request and its response strictly alternate. Reject pipelined
        // bytes, invalid UTF-8, duplicate names and noncanonical frames.
        for (;;) {
          const {value, done} = await input.next();
          if (done || !Buffer.isBuffer(value) || line.length + value.length > 4096) throw Error();
          line = Buffer.concat([line, value]);
          if (line.includes(10)) break;
        }
        const parsed = JSON.parse(line.toString('utf8'));
        if (!line.equals(Buffer.from(JSON.stringify(parsed) + '\n'))) throw Error();
        return parsed;
      },
      async send(message) {
        const line = JSON.stringify(message) + '\n';
        if (Buffer.byteLength(line) > 4096 || socket.destroyed || !socket.writable) throw Error();
        await new Promise((resolve, reject) =>
          socket.write(line, error => error ? reject(error) : resolve()));
      }
    });
  } catch {
    throw Error('A2 private channel failed');
  } finally {
    clearTimeout(limit);
    socket?.destroy();
  }
}
