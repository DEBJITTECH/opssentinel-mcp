import pg from 'pg';
import { createApp } from './app.js';
import { createMemoryStore, createPostgresStore } from './store.js';

const { Pool } = pg;

const port = Number(process.env.PORT || 8088);
const storageMode = (process.env.STORAGE_MODE || 'postgres').toLowerCase();

async function createConfiguredStore() {
  if (storageMode === 'memory') return createMemoryStore();
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) throw new Error('DATABASE_URL is required when STORAGE_MODE=postgres');
  const pool = new Pool({
    connectionString,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000,
  });
  const store = createPostgresStore(pool);
  await store.ensureSchema();
  return store;
}

const store = await createConfiguredStore();
const app = createApp({ store });

app.server.listen(port, '0.0.0.0', () => {
  console.log(
    JSON.stringify({
      timestamp: new Date().toISOString(),
      level: 'info',
      msg: `OpsSentinel MCP Control Plane listening on port ${port}`,
      storageEngine: store.engine,
    })
  );
});

const handleSignal = async (signal) => {
  console.log(JSON.stringify({ timestamp: new Date().toISOString(), level: 'info', msg: `Received ${signal}, shutting down` }));
  await app.shutdown();
  process.exit(0);
};

process.on('SIGINT', () => handleSignal('SIGINT'));
process.on('SIGTERM', () => handleSignal('SIGTERM'));
