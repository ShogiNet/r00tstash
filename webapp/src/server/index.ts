import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from './app.js';
import { GoogleDriveOAuthStorage } from './driveStorage.js';
import { FirestoreHubRepository } from './repository.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Load local .env if present (never fatal on Cloud Run where env vars are injected)
try {
  const loadEnvFile = (process as NodeJS.Process & { loadEnvFile?: (p?: string) => void }).loadEnvFile;
  loadEnvFile?.(path.resolve(__dirname, '../../.env'));
} catch (err: unknown) {
  if ((err as { code?: string })?.code !== 'ENOENT') {
    throw err;
  }
}

const repo = new FirestoreHubRepository();
const driveStorage = new GoogleDriveOAuthStorage();
const app = createApp({ repo, driveStorage });

const port = Number(process.env.PORT) || 8080;
const host = process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1';

app.listen(port, host, () => {
  console.log(`r00tstash hub listening on http://localhost:${port}`);
});
