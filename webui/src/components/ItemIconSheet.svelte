<script>
  /** Choose an item's icon (every kind): a picture of your own, a bundled logo, a built-in symbol, or the
   *  automatic icon. Stored on this device only. */
  import { dialog } from '../lib/dialog.js';
  import { call } from '../lib/api.js';
  import { t } from '../lib/i18n.svelte.js';
  import { toast } from '../lib/toast.js';
  import { allLogos, GLYPH_NAMES, glyphFor, glyphPath } from '../lib/siteLogos.js';
  import { iconFromFile } from '../lib/iconPicture.js';
  import Button from './Button.svelte';
  import ItemTile from './ItemTile.svelte';

  let { selected, kind, origin = null, onclose, onsaved = undefined } = $props();
  let loaded = $state(false);
  let initial = null;
  // The pending choice in the item_icon_get shape; a new picture also keeps `data` for the call.
  let pending = $state(null);
  let query = $state('');
  let busy = $state(false);
  let error = $state('');
  let fileInput = $state();
  const titleId = `ii-${Math.random().toString(36).slice(2, 9)}`;
  const logos = allLogos();
  const tint = $derived(glyphFor(kind).tint);

  async function load() {
    const result = await call('item_icon_get', selected);
    if (!result.ok) { toast(result.error.message, '', 'error'); onclose(); return; }
    initial = result.choice ?? null;
    pending = initial;
    loaded = true;
  }
  $effect(() => { load(); });

  const shown = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return q ? logos.filter((logo) => logo.title.toLowerCase().includes(q)) : logos;
  });
  const previewIcon = $derived(pending?.type === 'image' ? pending.url : null);
  const previewChoice = $derived(pending && pending.type !== 'image' ? pending : null);

  function same(a, b) {
    if (!a || !b) return a === b;
    if (a.type !== b.type) return false;
    if (a.type === 'logo') return a.slug === b.slug;
    if (a.type === 'glyph') return a.name === b.name;
    return !a.data && !b.data && a.url === b.url;
  }

  async function picked(event) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    error = '';
    const result = await iconFromFile(file);
    if (result.error) { error = t('itemIcon.err.image'); return; }
    pending = { type: 'image', url: result.dataUrl, data: result.data };
  }

  function choose(choice) { error = ''; pending = choice; }

  async function save() {
    if (same(pending, initial)) { onclose(); return; }
    const choice = pending?.type === 'image' ? { type: 'image', data: pending.data }
      : pending?.type === 'logo' ? { type: 'logo', slug: pending.slug }
      : pending?.type === 'glyph' ? { type: 'glyph', name: pending.name } : null;
    busy = true;
    error = '';
    const result = await call('item_icon_set', selected, choice);
    busy = false;
    if (!result.ok) {
      error = result.error?.code === 'unknown' ? t('itemIcon.err.unknown') : (result.error?.message || t('itemIcon.err.failed'));
      return;
    }
    toast(t('itemIcon.saved'));
    onsaved?.(result);
    onclose();
  }
</script>

<div class="scrim">
  <div class="card glass" role="dialog" aria-modal="true" aria-labelledby={titleId} use:dialog={{ onescape: onclose }}>
    <header>
      <h2 id={titleId}>{t('itemIcon.title')}</h2>
      <button class="close" aria-label={t('common.close')} onclick={onclose}>✕</button>
    </header>
    {#if loaded}
      <div class="top">
        <span class="preview" data-testid="icon-preview"><ItemTile {kind} {origin} icon={previewIcon} choice={previewChoice} size={48} /></span>
        <div class="top-actions">
          <Button label={t('itemIcon.choosePicture')} disabled={busy} onclick={() => fileInput?.click()} />
          <Button label={t('itemIcon.automatic')} disabled={busy || pending === null} onclick={() => choose(null)} />
        </div>
        <input class="sr-only" type="file" accept="image/*" tabindex="-1" aria-hidden="true" data-testid="icon-file"
          bind:this={fileInput} onchange={picked} />
      </div>
      <p class="note">{t('itemIcon.pictureNote')}</p>

      <h3>{t('itemIcon.symbols')}</h3>
      <div class="glyphs" role="group" aria-label={t('itemIcon.symbols')}>
        {#each GLYPH_NAMES as name (name)}
          <button class="pick glyph tint-{tint}" aria-label={t(`itemIcon.glyph.${name}`)} title={t(`itemIcon.glyph.${name}`)}
            aria-pressed={pending?.type === 'glyph' && pending.name === name} disabled={busy}
            onclick={() => choose({ type: 'glyph', name })}>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d={glyphPath(name)} /></svg>
          </button>
        {/each}
      </div>

      <h3>{t('itemIcon.logos')}</h3>
      <input class="search" type="search" placeholder={t('itemIcon.search')} aria-label={t('itemIcon.search')} bind:value={query} />
      <div class="logos" role="group" aria-label={t('itemIcon.logos')}>
        {#each shown as logo (logo.slug)}
          <button class="pick logo" style:background={logo.hex} aria-label={logo.title} title={logo.title}
            aria-pressed={pending?.type === 'logo' && pending.slug === logo.slug} disabled={busy}
            onclick={() => choose({ type: 'logo', slug: logo.slug })}>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d={logo.path} fill={logo.light ? '#111' : '#fff'} /></svg>
          </button>
        {:else}
          <p class="note none">{t('itemIcon.noLogos')}</p>
        {/each}
      </div>

      {#if error}<p class="error" role="alert">{error}</p>{/if}
      <div class="actions">
        <Button label={t('common.cancel')} onclick={onclose} />
        <Button label={t('common.save')} variant="primary" disabled={busy} onclick={save} />
      </div>
    {/if}
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; display: grid; place-items: center; background: var(--scrim); z-index: 50; }
  .card { width: min(460px, calc(100vw - 48px)); max-height: calc(100vh - 64px); overflow-y: auto; border-radius: var(--radius-card); padding: 18px 20px; display: grid; gap: 10px; }
  header { display: flex; align-items: center; gap: 8px; }
  h2 { margin: 0; flex: 1; font: 600 17px var(--font-display); }
  h3 { margin: 4px 0 0; font-size: 12.5px; font-weight: 600; color: var(--text-muted); }
  .close { background: none; border: none; color: var(--text-muted); cursor: pointer; }
  .top { display: flex; align-items: center; gap: 14px; }
  .preview { display: grid; }
  .top-actions { display: flex; flex-wrap: wrap; gap: 8px; }
  .search { font: inherit; color: inherit; background: var(--group); border: 1px solid var(--separator); border-radius: 8px; padding: 6px 10px; }
  .glyphs, .logos { display: grid; grid-template-columns: repeat(auto-fill, minmax(36px, 1fr)); gap: 6px; }
  .logos { max-height: 220px; overflow-y: auto; padding: 2px; }
  .pick { width: 36px; height: 36px; border-radius: 10px; border: 2px solid transparent; display: grid; place-items: center; cursor: pointer; padding: 0; }
  .pick svg { width: 60%; height: 60%; display: block; }
  .pick[aria-pressed="true"] { border-color: var(--accent); box-shadow: 0 0 0 2px var(--accent); }
  .pick:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .glyph { color: var(--tint); background: color-mix(in srgb, var(--tint) 16%, transparent); }
  .glyph path { fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
  .tint-link { --tint: var(--link); }
  .tint-success { --tint: var(--success); }
  .tint-warning { --tint: var(--warning); }
  .tint-identity { --tint: #b9a2ff; }
  @media (prefers-color-scheme: light) { :global(:root:not([data-theme="dark"])) .tint-identity { --tint: #6d4aff; } }
  :global(:root[data-theme="light"]) .tint-identity { --tint: #6d4aff; }
  .none { grid-column: 1 / -1; }
  .note { color: var(--text-muted); font-size: 12.5px; margin: 0; }
  .error { color: var(--danger); font-size: 12.5px; margin: 0; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
