// Scheduled cleanup for the website's download-click D1 database.
// Cloudflare Pages Functions do not support Cron Triggers, so this Worker has
// only a scheduled handler and no HTTP route.

export const CLICK_RETENTION_SECONDS = 396 * 86400; // 13 months
export const GCLID_RETENTION_SECONDS = 90 * 86400;

export async function cleanExpiredClicks(db, now = Date.now()) {
  const nowSeconds = Math.floor(now / 1000);
  await db.batch([
    db.prepare("DELETE FROM clicks WHERE ts < ?").bind(nowSeconds - CLICK_RETENTION_SECONDS),
    db.prepare("UPDATE clicks SET gclid = '' WHERE gclid != '' AND ts < ?").bind(nowSeconds - GCLID_RETENTION_SECONDS),
  ]);
}

export async function scheduledCleanup(env) {
  try {
    await cleanExpiredClicks(env.CLICKS);
  } catch {
    // Do not log D1 error details or data. The generic throw still marks the
    // scheduled invocation as failed for operational monitoring.
    console.error("click-retention: scheduled cleanup failed");
    throw new Error("click retention cleanup failed");
  }
}

export default {
  scheduled(_controller, env, ctx) {
    ctx.waitUntil(scheduledCleanup(env));
  },
};
