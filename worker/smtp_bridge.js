// SMTP tunnel bridge: accepts a WebSocket upgrade, opens a raw TCP connection
// to ?host=&port= via cloudflare:sockets, and relays bytes both ways.
// __KEY__ is replaced with a random token at deploy time (see SmtpWorkerApi)
// so the Worker is not an open relay for strangers.
import { connect } from 'cloudflare:sockets';

const KEY = "__KEY__";

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (KEY && url.searchParams.get('key') !== KEY) {
      return new Response('forbidden', { status: 403 });
    }
    if (request.headers.get('Upgrade') !== 'websocket') {
      return new Response('expected websocket', { status: 426 });
    }
    const host = url.searchParams.get('host');
    const port = parseInt(url.searchParams.get('port') || '587', 10);
    if (!host || !(port > 0 && port < 65536)) {
      return new Response('missing host/port', { status: 400 });
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    let tcp;
    try {
      tcp = connect({ hostname: host, port: port });
    } catch (e) {
      try { server.close(1011, 'tcp connect failed'); } catch (_) {}
      return new Response(null, { status: 101, webSocket: client });
    }

    const writer = tcp.writable.getWriter();
    let closed = false;
    const closeAll = () => {
      if (closed) return;
      closed = true;
      try { writer.close(); } catch (_) {}
      try { server.close(); } catch (_) {}
    };

    server.addEventListener('message', async (event) => {
      try {
        const data = event.data;
        if (typeof data === 'string') {
          await writer.write(new TextEncoder().encode(data));
        } else {
          await writer.write(data);
        }
      } catch (_) {
        closeAll();
      }
    });
    server.addEventListener('close', closeAll);
    server.addEventListener('error', closeAll);

    tcp.readable.pipeTo(new WritableStream({
      write(chunk) {
        try { server.send(chunk); } catch (_) { closeAll(); }
      },
      close() { closeAll(); },
      abort() { closeAll(); }
    })).catch(() => closeAll());

    return new Response(null, { status: 101, webSocket: client });
  }
};
