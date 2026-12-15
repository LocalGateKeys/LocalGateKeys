<script>
  /** Select mode header over the item list: "N selected", Select all / Deselect all, and the actions
   *  (Delete, Move to collection, Favorite, Unfavorite, Export). Done (or Esc) leaves select mode. */
  import { formatNumber, t } from '../lib/i18n.svelte.js';
  import Button from './Button.svelte';

  let { count, total, onselectall, ondeselectall, ondone, onaction } = $props();
</script>

<div class="bulk" role="toolbar" aria-label={t('bulk.actions')}>
  <div class="head">
    <strong class="count" aria-live="polite">{t('bulk.selectedCount', { count, number: formatNumber(count) })}</strong>
    {#if count < total}<Button variant="link" label={t('bulk.selectAll')} onclick={onselectall} />{/if}
    {#if count}<Button variant="link" label={t('bulk.deselectAll')} onclick={ondeselectall} />{/if}
    <span class="spacer"></span>
    <Button label={t('bulk.done')} onclick={ondone} />
  </div>
  <div class="actions">
    <Button variant="danger" label={t('bulk.delete')} disabled={!count} onclick={() => onaction('delete')} />
    <Button label={t('bulk.move')} disabled={!count} onclick={() => onaction('move')} />
    <Button label={t('bulk.favorite')} disabled={!count} onclick={() => onaction('favorite')} />
    <Button label={t('bulk.unfavorite')} disabled={!count} onclick={() => onaction('unfavorite')} />
    <Button label={t('bulk.export')} disabled={!count} onclick={() => onaction('export')} />
  </div>
</div>

<style>
  .bulk { display: grid; gap: 6px; padding: 6px 16px 8px; }
  .head, .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
  .count { font-size: 13px; margin-right: 4px; }
  .spacer { flex: 1; }
  .actions :global(.btn) { height: 28px; padding: 0 12px; font-size: 12.5px; }
</style>
