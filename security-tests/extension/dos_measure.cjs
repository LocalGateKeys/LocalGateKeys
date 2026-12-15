"use strict";
// D3: three background tabs of an unrelated page running the pushState loop,
// no user input. Counts native requests (agent log) over 15 s; the caller
// samples native-host processes meanwhile.
const L = require("./lib.cjs");

(async () => {
  const { context } = await L.launch("dos");
  const n0 = L.agentLog().length;
  const t0 = Date.now();
  for (let i = 0; i < 3; i++) {
    const page = await context.newPage();
    await page.goto(`https://news${i}.test/dos-push.html`);
  }
  await L.sleep(15000);
  const reqs = L.agentLog().slice(n0).filter(e => e.req);
  const by = {};
  for (const e of reqs) by[e.req.action] = (by[e.req.action] || 0) + 1;
  const secs = (Date.now() - t0) / 1000;
  console.log(JSON.stringify({ requests: reqs.length, seconds: secs, perSecond: +(reqs.length / secs).toFixed(1), by }));
  await context.close();
})().catch(e => { console.error(e); process.exit(1); });
