<script>
  /** Always-visible line in the main window while scheduled backups are paused, failed or need the user (audit H5):
   *  one sentence and one "Fix now" button that opens the place to fix it. Python decides (backup_attention). */
  import { t } from '../lib/i18n.svelte.js';
  import { call, on } from '../lib/api.js';

  let { onroute } = $props();
  let attention = $state(null);

  async function load() {
    const result = await call('backup_attention');
    attention = result.ok ? result.attention ?? null : null;
  }

  $effect(() => {
    load();
    const offs = [on('backup.attention', load), on('items.changed', load)];
    const focus = () => load();
    window.addEventListener('focus', focus);
    return () => { offs.forEach((off) => off()); window.removeEventListener('focus', focus); };
  });

  function fix() {
    const action = attention?.action;
    if (action?.route) onroute?.(action.route, action.params ?? {});
  }
</script>

{#if attention}
  <div class="banner" role="alert" aria-label={t('backupBanner.label')}>
    <span class="icon" aria-hidden="true">!</span>
    <p>{attention.message}</p>
    <button type="button" onclick={fix}>{attention.action?.label ?? t('backupBanner.fixNow')}</button>
  </div>
{/if}

<style>
  .banner {
    display: flex; align-items: center; gap: 10px; margin: 0 0 8px; padding: 8px 12px;
    border-radius: 12px; border: 1px solid var(--warning);
    background: color-mix(in srgb, var(--warning) 14%, var(--wash-base));
  }
  .icon {
    flex: none; width: 20px; height: 20px; border-radius: 50%; display: grid; place-items: center;
    background: var(--warning); color: #1b1300; font-weight: 700; font-size: 13px;
  }
  p { margin: 0; flex: 1; min-width: 0; font-size: 13px; color: var(--text); }
  button {
    flex: none; height: 28px; padding: 0 14px; border-radius: 999px; cursor: pointer; font: inherit; font-size: 13px;
    font-weight: 600; border: 1px solid var(--accent); background: var(--accent); color: var(--on-accent);
  }
  button:hover { background: var(--accent-hover); }
</style>
