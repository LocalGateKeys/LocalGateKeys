import assert from "node:assert/strict";
import { test } from "node:test";

import worker, {
  CLICK_RETENTION_SECONDS,
  GCLID_RETENTION_SECONDS,
  cleanExpiredClicks,
  scheduledCleanup,
} from "../src/index.js";
import { MAX_CLICKS_PER_MINUTE, onRequestPost } from "../../../website/functions/api/dl.js";

function fakeD1({ fail = false } = {}) {
  const calls = [];
  return {
    calls,
    prepare(sql) {
      return {
        bind(...values) {
          return { sql, values };
        },
      };
    },
    async batch(statements) {
      if (fail) throw new Error("database failure includes private data");
      calls.push(statements);
    },
  };
}

test("cleanup deletes expired clicks and clears old GCLIDs in one D1 batch", async () => {
  const db = fakeD1();
  const now = 1_800_000_000_000;

  await cleanExpiredClicks(db, now);

  assert.equal(db.calls.length, 1);
  assert.deepEqual(db.calls[0], [
    {
      sql: "DELETE FROM clicks WHERE ts < ?",
      values: [Math.floor(now / 1000) - CLICK_RETENTION_SECONDS],
    },
    {
      sql: "UPDATE clicks SET gclid = '' WHERE gclid != '' AND ts < ?",
      values: [Math.floor(now / 1000) - GCLID_RETENTION_SECONDS],
    },
  ]);
});

test("scheduled cleanup is independent of request traffic", async () => {
  const db = fakeD1();
  let pending;

  worker.scheduled({}, { CLICKS: db }, { waitUntil(promise) { pending = promise; } });
  await pending;

  assert.equal(db.calls.length, 1);
});

test("click handler only inserts the click; scheduled cleanup owns retention", async () => {
  const statements = [];
  const env = {
    CLICKS: {
      prepare(sql) {
        return {
          bind(...values) {
            return {
              async run() {
                statements.push({ sql, values });
              },
            };
          },
        };
      },
    },
  };
  const response = await onRequestPost({
    request: new Request("https://localgatekeys.app/api/dl", {
      method: "POST",
      headers: { Origin: "https://localgatekeys.app" },
      body: JSON.stringify({ store: "microsoft_store" }),
    }),
    env,
  });

  assert.equal(response.status, 204);
  assert.equal(statements.length, 1);
  assert.equal(statements[0].sql,
    "INSERT INTO clicks (ts, store, label, page, country, gclid) SELECT ?1, ?2, ?3, ?4, ?5, ?6 " +
    "WHERE (SELECT COUNT(*) FROM (SELECT 1 FROM clicks WHERE ts > ?1 - 60 LIMIT ?7)) < ?7");
  assert.deepEqual(statements[0].values.slice(1, 6), ["microsoft_store", "", "", "", ""]);
  assert.equal(statements[0].values[6], MAX_CLICKS_PER_MINUTE);
});

async function sqliteD1() {
  const { DatabaseSync } = await import("node:sqlite");
  const fs = await import("node:fs");
  const db = new DatabaseSync(":memory:");
  db.exec(fs.readFileSync(new URL("../../../website/clicks-schema.sql", import.meta.url), "utf8"));
  const statement = (sql, args = []) => ({
    bind: (...values) => statement(sql, values),
    async run() { return { meta: { changes: db.prepare(sql).run(...args).changes } }; },
  });
  return { db, prepare: (sql) => statement(sql) };
}

test("click handler stores only up to the site-wide limit in 60 seconds, then admits clicks after the window", async () => {
  const CLICKS = await sqliteD1();
  const env = { CLICKS };
  const originalNow = Date.now;
  const base = 1_800_000_000_000;
  Date.now = () => base;
  const post = () => onRequestPost({
    request: new Request("https://localgatekeys.app/api/dl", {
      method: "POST",
      headers: { Origin: "https://localgatekeys.app" },
      body: JSON.stringify({ store: "microsoft_store" }),
    }),
    env,
  });
  try {
    for (let i = 0; i < MAX_CLICKS_PER_MINUTE - 1; i++) assert.equal((await post()).status, 204);
    assert.equal((await post()).status, 204, "the twentieth click is accepted");
    const capped = await post();
    assert.equal(capped.status, 429);
    assert.equal(capped.headers.get("Retry-After"), "60");
    assert.equal(CLICKS.db.prepare("SELECT COUNT(*) AS n FROM clicks").get().n, MAX_CLICKS_PER_MINUTE);
    Date.now = () => base + 61_000;
    assert.equal((await post()).status, 204, "expired rows no longer count against the cap");
    assert.equal(CLICKS.db.prepare("SELECT COUNT(*) AS n FROM clicks").get().n, MAX_CLICKS_PER_MINUTE + 1);
  } finally {
    Date.now = originalNow;
    CLICKS.db.close();
  }
});

test("scheduled cleanup reports a generic error without logging D1 details", async () => {
  const originalError = console.error;
  const messages = [];
  console.error = (...args) => messages.push(args.join(" "));
  try {
    await assert.rejects(scheduledCleanup({ CLICKS: fakeD1({ fail: true }) }), {
      message: "click retention cleanup failed",
    });
  } finally {
    console.error = originalError;
  }
  assert.deepEqual(messages, ["click-retention: scheduled cleanup failed"]);
  assert.equal(messages.join(" ").includes("private data"), false);
});
