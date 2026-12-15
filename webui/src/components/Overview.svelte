<script>
  /** Overview boxes above the list: password health, coming up (opens Reminders), backup & recovery.
   *  The chevron folds them (and the 2FA codes grid Home shows below) to one summary line; Home keeps the
   *  choice through the overview_collapsed_set bridge call. */
  import { call } from '../lib/api.js';
  import { formatNumber, t } from '../lib/i18n.svelte.js';

  let { overview = null, onreminders = undefined, collapsed = false, ontoggle = undefined } = $props();
  const cardsId = `ov-${Math.random().toString(36).slice(2, 9)}`;

  // The codes count for the summary line (the codes grid is not shown while folded).
  let codesCount = $state(0);
  $effect(() => {
    if (!collapsed || !overview) return;
    let live = true;
    call('codes_list').then((result) => { if (live && result?.ok) codesCount = result.codes.length; });
    return () => { live = false; };
  });

  const summary = $derived.by(() => {
    if (!overview) return [];
    const parts = [];
    const health = overview.health;
    parts.push(health && health.score !== null && health.score !== undefined
      ? `${t('overview.health')} ${formatNumber(health.score)}` : (health?.label ?? t('overview.noLogins')));
    if (overview.reminders?.length) parts.push(`${t('overview.comingUp')} ${formatNumber(overview.reminders.length)}`);
    parts.push(overview.backup?.last_at ? t('overview.lastBackup', { when: ago(Date.now() / 1000 - overview.backup.last_at) })
      : t('overview.noBackup'));
    if (codesCount) parts.push(`${t('codesCard.title')} ${formatNumber(codesCount)}`);
    return parts;
  });

  function ago(seconds) {
    if (seconds < 3600) return t('overview.withinHour');
    if (seconds < 86400) {
      const h = Math.floor(seconds / 3600);
      return t('overview.hoursAgo', { count: h, number: formatNumber(h) });
    }
    const d = Math.floor(seconds / 86400);
    return t('overview.daysAgo', { count: d, number: formatNumber(d) });
  }
</script>

{#snippet chevron()}
  <button type="button" class="chevron" class:closed={collapsed} aria-expanded={!collapsed} aria-controls={collapsed ? undefined : cardsId}
    aria-label={collapsed ? t('overview.expand') : t('overview.collapse')} title={collapsed ? t('overview.expand') : t('overview.collapse')}
    onclick={() => ontoggle?.(!collapsed)}>
    <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true"><path d="M3 5l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" /></svg>
  </button>
{/snippet}

{#if overview && collapsed}
  <div class="summary">
    <span class="summary-text">{summary.join(' · ')}</span>
    {@render chevron()}
  </div>
{:else if overview}
  <div class="wrap">
  <div class="cards" id={cardsId}>
    <div class="card group">
      <div class="title">{t('overview.health')}</div>
      {#if overview.health?.score !== null && overview.health}
        <div class="big">{overview.health.score}<span class="of">{t('overview.scoreOf', { label: overview.health.label })}</span></div>
        <div class="pills"><span>{t('overview.weak', { number: formatNumber(overview.health.weak) })}</span><span>{t('overview.reused', { number: formatNumber(overview.health.reused) })}</span><span>{t('overview.no2fa', { number: formatNumber(overview.health.no_2fa) })}</span></div>
      {:else}
        <div class="muted">{overview.health?.label ?? t('overview.noLogins')}</div>
      {/if}
    </div>
    <button type="button" class="card group open" aria-label={`${t('overview.comingUp')}: ${t('overview.openReminders')}`}
      title={t('overview.openReminders')} onclick={() => onreminders?.()}>
      <span class="title">{t('overview.comingUp')}</span>
      {#each overview.reminders as line (line.date + line.label)}
        <span class="line"><span class="date">{line.date}</span><span class="what">{line.label}</span><span class="meta" class:overdue={line.overdue}>{line.meta}</span></span>
      {:else}
        <span class="muted">{t('overview.nothingComingUp')}</span>
      {/each}
    </button>
    <div class="card group">
      <div class="title">{t('overview.backup')}</div>
      {#if overview.backup?.last_at}
        <div class="pill" class:stale={overview.backup.stale}>{t('overview.lastBackup', { when: ago(Date.now() / 1000 - overview.backup.last_at) })}</div>
      {:else}
        <div class="pill stale">{t('overview.noBackup')}</div>
      {/if}
      {#if overview.backup?.warning}<div class="warn">{overview.backup.warning}</div>{/if}
    </div>
  </div>
  {@render chevron()}
  </div>
{/if}

<style>
  /* Three small boxes in one row; text wraps inside them, nothing is clipped at the narrowest window. */
  .wrap { display: flex; align-items: flex-start; gap: 4px; padding: 4px 10px 8px 14px; }
  .cards { flex: 1; min-width: 0; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
  /* Folded: one slim line in place of the boxes and the codes grid. */
  .summary { display: flex; align-items: center; gap: 4px; padding: 2px 10px 6px 16px; font-size: 12px; color: var(--text-muted); }
  .summary-text { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .chevron {
    flex: none; display: inline-grid; place-items: center; width: 22px; height: 22px; padding: 0; border-radius: 6px;
    background: none; border: none; color: var(--text-muted); cursor: pointer;
  }
  .chevron:hover { color: var(--text); background: var(--glass); }
  .chevron:focus-visible { outline: 2px solid var(--link); outline-offset: 1px; }
  .chevron svg { transition: transform 0.15s; }
  .chevron.closed svg { transform: rotate(-90deg); }
  @media (prefers-reduced-motion: reduce) { .chevron svg { transition: none; } }
  .card { padding: 8px 10px; display: grid; grid-template-columns: minmax(0, 1fr); align-content: start; gap: 4px; min-width: 0; font-size: 12px;
    overflow-wrap: anywhere; }
  button.card { border: none; color: inherit; font: inherit; font-size: 12px; text-align: left; cursor: pointer; }
  button.card:hover { filter: brightness(1.15); }
  button.card:focus-visible { outline: 2px solid var(--link); outline-offset: 1px; }
  .title { font-weight: 600; font-size: 11.5px; hyphens: auto; overflow-wrap: break-word; word-break: normal; color: var(--text-muted); }
  .big { font: 600 18px var(--font-display); }
  .of { font: 400 12px var(--font-ui); color: var(--text-muted); }
  .pills { display: flex; gap: 4px; flex-wrap: wrap; }
  .pills span, .pill { padding: 1px 7px; border-radius: 9px; background: var(--glass); width: fit-content; max-width: 100%; font-size: 11px; }
  .pill.stale { color: var(--warning); }
  .warn { color: var(--danger); font-size: 11.5px; }
  .muted { color: var(--text-muted); }
  .line { display: flex; flex-wrap: wrap; column-gap: 6px; }
  .date { color: var(--text-faint); }
  .what { min-width: 0; }
  .meta { color: var(--text-muted); }
  .overdue { color: var(--danger); }
</style>
