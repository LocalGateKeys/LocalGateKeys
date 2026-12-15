<script>
  /** Choose which collections one item is in (every kind). Shared read-only collections are shown but locked;
   *  at most `limit` collections; collections travel mode hides are never listed and stay as they are. */
  import { dialog } from '../lib/dialog.js';
  import { call } from '../lib/api.js';
  import { t } from '../lib/i18n.svelte.js';
  import { toast } from '../lib/toast.js';
  import Button from './Button.svelte';

  let { selected, onclose, onsaved = undefined, onmanage = undefined } = $props();
  let data = $state(null);
  let picked = $state([]);
  let busy = $state(false);
  let error = $state('');
  const titleId = `ic-${Math.random().toString(36).slice(2, 9)}`;

  async function load() {
    const result = await call('item_collections_get', selected);
    if (!result.ok) { toast(result.error.message, '', 'error'); onclose(); return; }
    data = result;
    picked = [...result.collection_ids];
  }
  $effect(() => { load(); });

  const full = $derived(!!data && picked.length >= data.limit);

  function toggle(id, on) {
    picked = on ? [...picked, id] : picked.filter((value) => value !== id);
  }

  async function save() {
    busy = true;
    error = '';
    const result = await call('item_collections_set', selected, picked, data.revision);
    busy = false;
    if (!result.ok) {
      error = result.error.message;
      if (result.error.code === 'stale') await load();
      return;
    }
    toast(t('itemCollections.saved'));
    onsaved?.(result);
    onclose();
  }
</script>

<div class="scrim">
  <div class="card glass" role="dialog" aria-modal="true" aria-labelledby={titleId} use:dialog={{ onescape: onclose }}>
    <header>
      <h2 id={titleId}>{t('itemCollections.title')}</h2>
      <button class="close" aria-label={t('common.close')} onclick={onclose}>✕</button>
    </header>
    {#if data}
      {#if !data.collections.length}
        <p class="muted">{t('itemCollections.empty')}</p>
        {#if onmanage}<div class="actions"><Button label={t('nav.collections.manage')} onclick={() => { onclose(); onmanage(); }} /></div>{/if}
      {:else}
        {#if !data.can_change}<p class="note" role="status">{t('itemCollections.readOnly')}</p>{/if}
        <fieldset class="group list" aria-describedby={`${titleId}-limit`}>
          <legend class="sr-only">{t('itemCollections.title')}</legend>
          {#each data.collections as row (row.id)}
            {@const on = picked.includes(row.id)}
            <label class="row" class:locked={row.read_only}>
              <input type="checkbox" checked={on} disabled={busy || !data.can_change || row.read_only || (full && !on) || (row.archived && !on)}
                onchange={(e) => toggle(row.id, e.currentTarget.checked)} />
              <span class="name">{row.label}</span>
              {#if row.read_only}<span class="badge">{t('itemCollections.readOnlyBadge')}</span>{/if}
              {#if row.archived}<span class="badge">{t('itemCollections.archivedBadge')}</span>{/if}
            </label>
          {/each}
        </fieldset>
        <p class="note" id={`${titleId}-limit`}>{t('itemCollections.limitNote', { count: data.limit })}</p>
        {#if data.collections.some((row) => row.read_only)}<p class="note">{t('itemCollections.readOnlyNote')}</p>{/if}
        {#if error}<p class="error" role="alert">{error}</p>{/if}
        <div class="actions">
          <Button label={t('common.cancel')} onclick={onclose} />
          <Button label={t('common.save')} variant="primary" disabled={busy || !data.can_change} onclick={save} />
        </div>
      {/if}
    {/if}
  </div>
</div>

<style>
  .scrim { position: fixed; inset: 0; display: grid; place-items: center; background: var(--scrim); z-index: 50; }
  .card { width: min(420px, calc(100vw - 48px)); max-height: calc(100vh - 64px); overflow-y: auto; border-radius: var(--radius-card); padding: 18px 20px; display: grid; gap: 10px; }
  header { display: flex; align-items: center; gap: 8px; }
  h2 { margin: 0; flex: 1; font: 600 17px var(--font-display); }
  .close { background: none; border: none; color: var(--text-muted); cursor: pointer; }
  .list { margin: 0; padding: 0; border: none; display: grid; }
  .row { display: flex; align-items: center; gap: 8px; padding: 9px 14px; cursor: pointer; }
  .row + .row { border-top: 1px solid var(--separator); }
  .row.locked { cursor: default; }
  .name { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .badge { font-size: 11.5px; color: var(--text-muted); padding: 1px 8px; border-radius: 10px; background: var(--glass); }
  .note, .muted { color: var(--text-muted); font-size: 12.5px; margin: 0; }
  .error { color: var(--danger); font-size: 12.5px; margin: 0; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
