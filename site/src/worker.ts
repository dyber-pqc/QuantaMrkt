// Custom Worker entry: Astro's normal fetch handler plus a `scheduled`
// handler for the Cron Triggers in wrangler.toml:
//   "0 * * * *"      HuggingFace sync, signing, block minting, then the
//                    chain-head witness (Rekor) and publisher re-checks
//   "2-57/5 * * * *" independent file verification (download, hash, scan)
import type { SSRManifest } from 'astro';
import { App } from 'astro/app';
import { handle } from '@astrojs/cloudflare/handler';
import { runScheduledSync } from './lib/scheduled-sync';
import { configurePqcSigner } from './lib/pqc-signer';
import { runFileVerification } from './lib/file-verifier';
import { witnessChainHead } from './lib/witness';
import { recheckPublishers } from './lib/publishers';
import type { PqcSignerEnv } from './lib/pqc-signer';
import type { ScheduledSyncEnv } from './lib/scheduled-sync';
import type { FileVerifyEnv } from './lib/file-verifier';
import type { WitnessEnv } from './lib/witness';

type Env = ScheduledSyncEnv & PqcSignerEnv & FileVerifyEnv & WitnessEnv;

export const FILE_VERIFY_CRON = '2-57/5 * * * *';

async function hourly(env: Env) {
  const sync = await runScheduledSync(env, 'cron');
  let witness: unknown;
  try {
    witness = await witnessChainHead(env);
  } catch (err: any) {
    witness = { witnessed: false, error: err.message };
  }
  let publishers_rechecked: number | string;
  try {
    publishers_rechecked = await recheckPublishers(env.DB, 20, env.HF_TOKEN);
  } catch (err: any) {
    publishers_rechecked = `error: ${err.message}`;
  }
  return { ...sync, witness, publishers_rechecked };
}

export function createExports(manifest: SSRManifest) {
  const app = new App(manifest);
  return {
    default: {
      async fetch(request: Request, env: any, ctx: ExecutionContext) {
        configurePqcSigner(env);
        return handle(manifest, app, request as any, env, ctx as any);
      },
      async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext) {
        configurePqcSigner(env);
        const job = controller.cron === FILE_VERIFY_CRON ? 'file verification' : 'scheduled sync';
        const run = controller.cron === FILE_VERIFY_CRON ? runFileVerification(env) : hourly(env);
        ctx.waitUntil(
          run.then(
            (r) => console.log(job, JSON.stringify(r)),
            (err) => console.error(`${job} failed`, err),
          ),
        );
      },
    },
  };
}
