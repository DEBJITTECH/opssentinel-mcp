export function createSseBroker({ keepaliveMs = 20000 } = {}) {
  const clients = new Set();
  let counter = 0;

  const format = (event, data, id) =>
    `id: ${id}\nevent: ${event}\ndata: ${JSON.stringify(data)}\n\n`;

  const timer = setInterval(() => {
    for (const res of clients) {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clients.delete(res);
      }
    }
  }, keepaliveMs);
  timer.unref();

  return {
    addClient(req, res, initialSnapshot) {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.write('retry: 3000\n\n');
      res.write(format('snapshot', initialSnapshot, ++counter));
      clients.add(res);
      const cleanup = () => clients.delete(res);
      req.on('close', cleanup);
      res.on('error', cleanup);
    },

    broadcast(event, data) {
      const payload = format(event, data, ++counter);
      for (const res of clients) {
        try {
          res.write(payload);
        } catch {
          clients.delete(res);
        }
      }
    },

    clientCount() {
      return clients.size;
    },

    closeAll() {
      clearInterval(timer);
      for (const res of clients) {
        try {
          res.end();
        } catch {
          // Ignore already closed streams
        }
      }
      clients.clear();
    },
  };
}
