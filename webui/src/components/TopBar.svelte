<script>
  import { t } from '../lib/i18n.svelte.js';
  import Button from './Button.svelte';

  let { query = $bindable(''), oninput, onlock, onnew, onpalette, searchInput = $bindable() } = $props();
</script>

<div class="topbar">
  <div class="search glass">
    <span class="icon" aria-hidden="true">⌕</span>
    <input
      bind:this={searchInput}
      type="search"
      placeholder={t('topbar.search')}
      aria-label={t('topbar.search')}
      bind:value={query}
      {oninput}
      spellcheck="false"
    />
    {#if query}
      <!-- A visible clear button (the built-in one is hidden): empties the search and lists everything again. -->
      <button type="button" class="clear" aria-label={t('topbar.clear')} title={t('topbar.clear')}
              onclick={() => { query = ''; oninput?.(); searchInput?.focus(); }}>✕</button>
    {/if}
    <button class="hint" onclick={onpalette} aria-label={t('topbar.palette')}>Ctrl K</button>
  </div>
  <div class="actions">
    <Button label={t('topbar.lock')} variant="glass" onclick={onlock} />
    <Button label={t('topbar.newItem')} variant="primary" onclick={onnew} />
  </div>
</div>

<style>
  /* Wraps the buttons under the search field when the list column is narrow, so nothing spills into the detail pane. */
  .topbar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; padding: 10px 14px 6px; min-width: 0; }
  .search {
    flex: 1 1 180px; min-width: 0; max-width: 420px; height: 34px; border-radius: 17px;
    display: flex; align-items: center; gap: 8px; padding: 0 6px 0 12px;
  }
  .search input { flex: 1; min-width: 0; border: none; background: none; outline: none; user-select: text; }
  .search input::-webkit-search-cancel-button { display: none; }
  .icon { color: var(--text-muted); }
  .clear { flex: none; width: 24px; height: 24px; border: none; border-radius: 50%; background: none; color: var(--text-muted);
    font-size: 12px; cursor: pointer; display: grid; place-items: center; }
  .clear:hover { background: var(--glass-hover); color: var(--text); }
  .hint { border: none; background: none; color: var(--text-muted); font-size: 12px; cursor: pointer; padding: 4px 8px; }
  .actions { margin-left: auto; display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; min-width: 0; max-width: 100%; }
</style>
