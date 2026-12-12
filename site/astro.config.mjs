import { defineConfig } from 'astro/config';
import cloudflare from '@astrojs/cloudflare';
import tailwind from '@astrojs/tailwind';

export default defineConfig({
  output: 'server',
  adapter: cloudflare({
    // Adds a `scheduled` handler for the Cron Trigger in wrangler.toml
    workerEntryPoint: { path: 'src/worker.ts' },
  }),
  integrations: [tailwind()],
  site: 'https://quantamrkt.com',
  security: {
    checkOrigin: false,
  },
});
