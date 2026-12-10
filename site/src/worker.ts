// Custom Worker entry: Astro's normal fetch handler plus a `scheduled`
// handler, so the Cron Trigger in wrangler.toml runs the HuggingFace sync
// and block minting inside Cloudflare, with no external scheduler.
import type { SSRManifest } from 'astro';
import { App } from 'astro/app';
import { handle } from '@astrojs/cloudflare/handler';
import { runScheduledSync } from './lib/scheduled-sync';
import { configurePqcSigner } from './lib/pqc-signer';
import type { PqcSignerEnv } from './lib/pqc-signer';
import type { ScheduledSyncEnv } from './lib/scheduled-sync';

export function createExports(manifest: SSRManifest) {
  const app = new App(manifest);
  return {
    default: {
      async fetch(request: Request, env: any, ctx: ExecutionContext) {
        configurePqcSigner(env);
        return handle(manifest, app, request as any, env, ctx as any);
      },
      async scheduled(_controller: ScheduledController, env: ScheduledSyncEnv & PqcSignerEnv, ctx: ExecutionContext) {
        configurePqcSigner(env);
        ctx.waitUntil(
          runScheduledSync(env, 'cron').then(
            (r) => console.log('scheduled sync', JSON.stringify(r)),
            (err) => console.error('scheduled sync failed', err),
          ),
        );
      },
    },
  };
}
