import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: 'tests/e2e', timeout: 30_000, reporter: 'list',
  use: { baseURL: 'http://localhost:5199', channel: 'chromium', viewport: { width: 1000, height: 620 }, permissions: ['clipboard-read', 'clipboard-write'] },
  webServer: { command: 'node server.js', url: 'http://localhost:5199', env: { PORT: '5199' } }
});
