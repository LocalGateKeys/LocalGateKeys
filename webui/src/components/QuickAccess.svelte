<script>
  /** Quick access: search this profile from anywhere (hotkey, tray, palette) and open the item. */
  import { dialog } from '../lib/dialog.js';
  import { call } from '../lib/api.js';
  import { t } from '../lib/i18n.svelte.js';
  import { okOrToast } from '../lib/toast.js';

  let { onclose, onopen } = $props();
  const KINDS = [['', 'quickAccess.allTypes'], ['credentials', 'quickAccess.credentials'], ['note', 'quickAccess.notes'],
    ['bookmark', 'quickAccess.bookmarks'], ['safe', 'quickAccess.safe'], ['document', 'quickAccess.documents'],
    ['identity', 'quickAccess.identities']]; // labels are catalog keys
  let query = $state('');
  let kind = $state('');
  let rows = $state([]);
  let profile = $state('');
  let input = $state();
  let active = $state(0); // the row Enter opens from the search field (arrow keys move it)
  let timer = null;
  const optionId = (n) => `quick-access-option-${n}`;

  async function search() {
    const r = await call('quick_search', query, kind);
    if (okOrToast(r)) { rows = r.rows; profile = r.profile; active = 0; }
  }
  $effect(() => { search(); input?.focus(); });

  function typed() { clearTimeout(timer); timer = setTimeout(search, 120); }
  function keys(event) {
    if (event.key === 'Escape') { event.preventDefault(); onclose(); }
    if (event.target !== input) return; // buttons and the type picker keep their own keys
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (rows.length) active = (active + (event.key === 'ArrowDown' ? 1 : rows.length - 1)) % rows.length;
      document.getElementById(optionId(active))?.scrollIntoView({ block: 'nearest' });
    }
    if (event.key === 'Enter' && rows[active]) { event.preventDefault(); onopen(rows[active].ref); }
  }
</script>

<div class="scrim">
  <div class="card glass" role="dialog" aria-modal="true" use:dialog aria-label={t('quickAccess.title')} tabindex="-1" onkeydown={keys}>
    <h2>{t('quickAccess.title')}</h2>
    <p class="muted">{t('quickAccess.intro', { profile })}</p>
    <div class="bar">
      <input bind:this={input} bind:value={query} oninput={typed} placeholder={t('quickAccess.find')} aria-label={t('quickAccess.find')}
        role="combobox" aria-expanded={rows.length > 0} aria-controls="quick-access-results" aria-autocomplete="list"
        aria-activedescendant={rows[active] ? optionId(active) : undefined} />
      <select aria-label={t('quickAccess.type')} bind:value={kind} onchange={search}>{#each KINDS as [value, label] (value)}<option {value}>{t(label)}</option>{/each}</select>
    </div>
    <div class="group list" id="quick-access-results" role="listbox" aria-label={t('quickAccess.results')}>
      {#each rows as r, n (r.ref.id)}
        <button role="option" id={optionId(n)} aria-selected={n === active} class="row" class:active={n === active} onclick={() => onopen(r.ref)}><span>{r.title}</span><span class="muted">{r.subtitle}</span></button>
      {:else}<p class="empty">{t('quickAccess.noMatches')}</p>{/each}
    </div>
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; z-index: 55; background: var(--scrim); display: grid; place-items: start center; padding-top: 12vh; }
  .card { width: min(620px, calc(100% - 32px)); border-radius: 18px; padding: 18px; display: grid; gap: 10px;
    background: color-mix(in srgb, var(--wash-base-opaque) 94%, transparent); }
  h2 { margin: 0; font: 600 18px var(--font-display); }
  .muted { color: var(--text-muted); font-size: 12.5px; margin: 0; }
  .bar { display: flex; gap: 8px; }
  input, select { background: var(--group); color: var(--text); border: 1px solid var(--separator); border-radius: 10px; padding: 8px 10px; }
  input { flex: 1; user-select: text; }
  .list { max-height: 50vh; overflow: auto; }
  .row { display: flex; justify-content: space-between; gap: 10px; width: 100%; text-align: left; padding: 9px 14px; background: none; border: none; color: inherit; cursor: pointer; }
  .row + .row { border-top: 1px solid var(--separator); }
  .row:hover, .row.active { background: var(--group); }
  .empty { color: var(--text-muted); text-align: center; padding: 14px; margin: 0; }
</style>
