<script>
  /** Import conflicts (spec 2026-11-21): same site and username, different passwords. A card in the review
   *  step ("N logins have different passwords · Choose which one to keep") with Review and "Use newest for
   *  all"; Review opens a two-pane panel: the groups on the left, "Which password is current?" on the right. */
  import { formatDate, t } from '../lib/i18n.svelte.js';
  import { call } from '../lib/api.js';
  import { logoFor } from '../lib/siteLogos.js';
  import { nextGroup, optionLine, siteInitial, siteName } from '../lib/importConflicts.js';
  import Button from './Button.svelte';
  import ItemTile from './ItemTile.svelte';

  let { handle, groups = [], onreview, onerror } = $props();
  let open = $state(false);
  let currentId = $state(null);
  let choice = $state({});
  let revealed = $state({});
  let busy = $state(false);

  const current = $derived(groups.find((g) => g.id === currentId) ?? groups[0] ?? null);
  const selected = $derived(current ? (choice[current.id] ?? current.picked) : 0);

  $effect(() => () => { revealed = {}; });

  function show() { currentId = groups.find((g) => !g.decided)?.id ?? groups[0]?.id ?? null; open = true; }
  function close() { open = false; revealed = {}; }

  async function run(method, ...args) {
    if (busy) return null;
    busy = true;
    const r = await call(method, handle, ...args);
    busy = false;
    if (!r.ok) { onerror?.(r.error.message); return null; }
    onreview?.(r);
    return r;
  }
  async function decide(decision) {
    const id = current.id;
    const r = await run('import_decide_group', id, decision, decision === 'pick' ? selected : null);
    if (r) currentId = nextGroup(r.conflicts ?? [], id);
  }
  async function newest() { choice = {}; await run('import_use_newest'); }
  async function toggle(index) {
    const key = `${current.id}:${index}`;
    if (revealed[key] !== undefined) { const { [key]: _gone, ...rest } = revealed; revealed = rest; return; }
    const r = await call('import_conflict_reveal', handle, current.id, index);
    if (r.ok) revealed = { ...revealed, [key]: r.password }; else onerror?.(r.error.message);
  }
</script>

{#if groups.length}
  <div class="card glass" role="group" aria-label={t('importConflicts.cardTitle', { count: groups.length })}>
    <div class="text">
      <b>{t('importConflicts.cardTitle', { count: groups.length })}</b>
      <span class="muted">{t('importConflicts.cardSubtitle')}</span>
    </div>
    <Button label={t('importConflicts.useNewest')} onclick={newest} disabled={busy} />
    <Button label={t('importConflicts.review')} variant="primary" onclick={show} />
  </div>
{/if}

{#if open && current}
  <div class="panel glass" role="region" aria-label={t('importConflicts.list')}>
    <nav class="list group" aria-label={t('importConflicts.list')}>
      {#each groups as g (g.id)}
        <button class="item" class:active={g.id === current.id} aria-current={g.id === current.id} onclick={() => (currentId = g.id)}>
          {#if logoFor(g.origin)}<ItemTile kind="web" origin={g.origin} size={24} />{:else}<span class="initial" aria-hidden="true">{siteInitial(g)}</span>{/if}
          <span class="who"><span class="site">{siteName(g)}</span><span class="muted">{g.username}</span></span>
          {#if g.decided}<span class="check" role="img" aria-label={t('importConflicts.decided')}>✓</span>{/if}
        </button>
      {/each}
    </nav>
    <section class="chooser" aria-labelledby="conflict-heading">
      <div class="head">
        {#if logoFor(current.origin)}<ItemTile kind="web" origin={current.origin} size={36} />{:else}<span class="initial big" aria-hidden="true">{siteInitial(current)}</span>{/if}
        <div class="who"><span class="site">{siteName(current)}</span>
          <span class="muted">{current.username} · {t('importConflicts.foundIn', { count: current.places })}</span></div>
      </div>
      <h3 id="conflict-heading">{t('importConflicts.heading')}</h3>
      <div class="group options" role="radiogroup" aria-labelledby="conflict-heading">
        {#each current.options as o (o.index)}
          {@const key = `${current.id}:${o.index}`}
          <label class="option">
            <input type="radio" name="conflict-{current.id}" checked={selected === o.index}
              onchange={() => (choice = { ...choice, [current.id]: o.index })} />
            <span class="pw">
              <code>{revealed[key] ?? o.masked}</code>
              <span class="muted">{optionLine(o, t, formatDate)}</span>
            </span>
            <button type="button" class="show" onclick={() => toggle(o.index)}>
              {revealed[key] !== undefined ? t('importConflicts.hide') : t('importConflicts.show')}</button>
          </label>
        {/each}
      </div>
      <p class="muted">{t('importConflicts.note')}</p>
      <div class="bar">
        <Button label={t('importConflicts.keep')} variant="primary" onclick={() => decide('pick')} disabled={busy} />
        <Button label={t('importConflicts.keepBoth')} onclick={() => decide('keep_both')} disabled={busy} />
        {#if current.vault}<Button label={t('importConflicts.skip')} onclick={() => decide('skip')} disabled={busy} />{/if}
        <span class="spacer"></span>
        <Button label={t('importConflicts.useNewest')} onclick={newest} disabled={busy} />
        <Button label={t('common.done')} onclick={close} />
      </div>
    </section>
  </div>
{/if}

<style>
  .card { display: flex; align-items: center; gap: 8px; padding: 10px 14px; border-radius: var(--radius-card); }
  .text { flex: 1; display: flex; flex-direction: column; gap: 2px; }
  .muted { color: var(--text-muted); font-size: 12.5px; }
  .panel { position: absolute; inset: 10px; z-index: 33; border-radius: var(--radius-card); padding: 14px;
    display: grid; grid-template-columns: minmax(180px, 32%) 1fr; gap: 12px;
    background: color-mix(in srgb, var(--wash-base-opaque) 94%, transparent); }
  .list { overflow-y: auto; margin: 0; padding: 4px; }
  .item { display: flex; align-items: center; gap: 10px; width: 100%; padding: var(--row-pad); border: none;
    background: none; color: var(--text); text-align: left; border-radius: var(--radius-field); cursor: pointer; font: inherit; }
  .item:hover { background: var(--glass-hover); }
  .item.active { background: var(--glass); outline: 1px solid var(--glass-border); }
  .who { display: flex; flex-direction: column; min-width: 0; flex: 1; }
  .site { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .check { color: var(--success); font-weight: 700; }
  .initial { width: 24px; height: 24px; border-radius: 7px; display: grid; place-items: center; flex-shrink: 0;
    background: color-mix(in srgb, var(--link) 16%, transparent); color: var(--link); font-weight: 700; font-size: 13px; }
  .initial.big { width: 36px; height: 36px; border-radius: 10px; font-size: 17px; }
  .chooser { display: flex; flex-direction: column; gap: 8px; overflow-y: auto; min-width: 0; }
  .head { display: flex; align-items: center; gap: 12px; }
  .head .site { font: 600 17px var(--font-display); }
  h3 { margin: 6px 0 0; font: 600 15px var(--font-display); }
  .options { margin: 0; }
  .option { display: flex; align-items: center; gap: 10px; padding: var(--row-pad); cursor: pointer; }
  .option + .option { border-top: 1px solid var(--separator); }
  .option input { accent-color: var(--accent); }
  .pw { flex: 1; display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .pw code { font: 13px var(--font-mono); overflow-wrap: anywhere; }
  .show { background: none; border: none; color: var(--link); cursor: pointer; font: inherit; font-size: 12.5px; }
  .bar { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .spacer { flex: 1; }
  p { margin: 0; }
</style>
