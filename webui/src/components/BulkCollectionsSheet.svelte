<script>
  /** Move the selected items to one collection: each item leaves its other collections and joins the chosen one.
   *  Read-only shared memberships stay (the page cannot change them); collections travel mode hides are never
   *  listed and the bridge keeps them. Moves them all with one items_collections_move call (one vault save). */
  import { dialog } from '../lib/dialog.js';
  import { call } from '../lib/api.js';
  import { formatNumber, t } from '../lib/i18n.svelte.js';
  import { toast } from '../lib/toast.js';
  import Button from './Button.svelte';
  import Modal from './Modal.svelte';

  let { refs, onclose, ondone = undefined } = $props();
  let collections = $state(null);
  let target = $state('');
  let busy = $state(false);
  let confirming = $state(false);
  const targetName = $derived(collections?.find((row) => row.id === target)?.label ?? '');
  const titleId = `bc-${Math.random().toString(36).slice(2, 9)}`;

  async function load() {
    const result = await call('item_collections_get', refs[0]);
    if (!result.ok) { toast(result.error.message, '', 'error'); onclose(); return; }
    collections = result.collections.filter((row) => !row.read_only && !row.archived);
  }
  $effect(() => { load(); });

  async function move() {
    confirming = false;
    if (!target || busy) return;
    busy = true;
    // One bridge call, one vault save: per-item refusals (read-only shared, gone) come back in results.
    const result = await call('items_collections_move', refs, target);
    busy = false;
    if (!result?.ok) { toast(result?.error?.message ?? '', '', 'error'); return; }
    const errors = result.results.filter((row) => !row.ok).map((row) => row.error);
    const moved = result.done;
    const name = collections.find((row) => row.id === target)?.label ?? '';
    if (moved) toast(t('bulk.moved', { count: moved, number: formatNumber(moved), name }));
    if (errors.length) toast(t('bulk.failed', { count: errors.length, number: formatNumber(errors.length) }), errors[0], 'error');
    ondone?.();
    onclose();
  }
</script>

<div class="scrim">
  <div class="card glass" role="dialog" aria-modal="true" aria-labelledby={titleId} use:dialog={{ onescape: onclose }}>
    <header>
      <h2 id={titleId}>{t('bulk.moveTitle')}</h2>
      <button class="close" aria-label={t('common.close')} onclick={onclose}>✕</button>
    </header>
    {#if collections}
      {#if collections.length}
        <p class="note">{t('bulk.moveText')}</p>
        <fieldset class="group list">
          <legend class="sr-only">{t('bulk.moveTitle')}</legend>
          {#each collections as row (row.id)}
            <label class="row">
              <input type="radio" name={titleId} value={row.id} bind:group={target} disabled={busy} />
              <span class="name">{row.label}</span>
            </label>
          {/each}
        </fieldset>
      {:else}
        <p class="note">{t('bulk.noCollections')}</p>
      {/if}
      <div class="actions">
        <Button label={t('common.cancel')} onclick={onclose} />
        <Button label={t('bulk.moveAction')} variant="primary" busy={busy} disabled={!target} onclick={() => (confirming = true)} />
      </div>
    {/if}
  </div>
</div>
{#if confirming}
  <Modal title={t('bulk.moveConfirm', { count: refs.length, number: formatNumber(refs.length), name: targetName })}
    allowLabel={t('bulk.moveAction')} denyLabel={t('common.cancel')}
    onanswer={(yes) => { if (yes) move(); else confirming = false; }} />
{/if}

<style>
  .scrim { position: fixed; inset: 0; display: grid; place-items: center; background: var(--scrim); z-index: 50; }
  .card { width: min(420px, calc(100vw - 48px)); max-height: calc(100vh - 64px); overflow-y: auto; border-radius: var(--radius-card); padding: 18px 20px; display: grid; gap: 10px; }
  header { display: flex; align-items: center; gap: 8px; }
  h2 { margin: 0; flex: 1; font: 600 17px var(--font-display); }
  .close { background: none; border: none; color: var(--text-muted); cursor: pointer; }
  .list { margin: 0; padding: 0; border: none; display: grid; }
  .row { display: flex; align-items: center; gap: 8px; padding: 9px 14px; cursor: pointer; }
  .row + .row { border-top: 1px solid var(--separator); }
  .name { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .note { color: var(--text-muted); font-size: 12.5px; margin: 0; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
