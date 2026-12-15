<script>
  /** The item list: icon tiles, title, username, type and target; arrow keys move the selection.
   *  The selected login shows Copy user and Copy password in place of its target (oncopyfield(ref, field)).
   *  An item waiting for Pro (item.locked) is blurred under a "Pro required" pill and offers no copy; selecting it
   *  still shows its detail. waitingLine sits above the list. */
  import { t } from '../lib/i18n.svelte.js';
  import Button from './Button.svelte';
  import ItemTile from './ItemTile.svelte';

  let { items = [], selected = null, empty = null, onselect, onopen, onmenu, onemptyaction, ontrash, oncopy,
    oncopyfield = undefined, selecting = false, checked = new Set(), oncheck = undefined, waitingLine = '',
    onwaiting = undefined } = $props();
  const keyOf = (item) => `${item.ref.source}:${item.ref.id}`;
  // Ctrl/Shift-click (or any click while selecting) ticks rows instead of opening them.
  function rowClick(item, event) {
    if (oncheck && (selecting || event.ctrlKey || event.metaKey || event.shiftKey)) {
      event.preventDefault();
      oncheck(item, { shift: event.shiftKey, ctrl: event.ctrlKey || event.metaKey });
      return;
    }
    onselect(item.ref);
  }
  const isSelected = (item) => !!selected && item.ref.id === selected.id && item.ref.source === selected.source;

  let list = $state();
  const index = $derived(items.findIndex((i) => selected && i.ref.id === selected.id && i.ref.source === selected.source));

  /** Keys for the list. Home also forwards them here when focus is on the page or the search box,
   *  so arrows, Enter and Ctrl+C work without clicking the list first. Returns whether it used the key. */
  export function key(event) {
    if (!items.length) return false;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      list?.focus({ preventScroll: true });
      const step = event.key === 'ArrowDown' ? 1 : -1;
      const next = index < 0 ? (step > 0 ? 0 : items.length - 1) : Math.min(items.length - 1, Math.max(0, index + step));
      onselect(items[next].ref);
      list?.querySelectorAll('[role="option"]')[next]?.scrollIntoView?.({ block: 'nearest' });
    } else if (event.key === 'Enter' && index >= 0) {
      event.preventDefault();
      if (!items[index].locked) onopen(items[index].ref);
    } else if (event.key === ' ' && selecting && index >= 0) {
      event.preventDefault();
      oncheck?.(items[index], { shift: false, ctrl: true });
    } else if (event.key === 'Delete' && index >= 0) {
      ontrash?.(items[index].ref);
    } else if ((event.key === 'c' || event.key === 'C') && event.ctrlKey && !event.shiftKey && !event.altKey && index >= 0) {
      if (window.getSelection?.()?.toString()) return false; // copying selected text wins
      event.preventDefault();
      if (!items[index].locked) oncopy?.(items[index].ref); // nothing to copy from an item waiting for Pro
    } else if ((event.key === 'F10' && event.shiftKey) || event.key === 'ContextMenu') {
      if (index >= 0) {
        event.preventDefault();
        const row = list?.querySelectorAll('[role="option"]')[index]?.getBoundingClientRect();
        onmenu(items[index], row ? { x: row.left + 40, y: row.bottom } : { x: 200, y: 200 });
      }
    } else return false;
    return true;
  }

  const LOCK = 'M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6z';
  const FLAG = { breached: 'itemList.flagBreached', weak: 'itemList.flagWeak', reused: 'itemList.flagReused' };
</script>

{#if !items.length && empty}
  <div class="empty">
    <h2>{empty.title}</h2>
    <p>{empty.text}</p>
    {#if empty.action}<button class="link" onclick={() => onemptyaction(empty.action_id)}>{empty.action}</button>{/if}
    {#if empty.action2}<button class="link" onclick={() => onemptyaction(empty.action2_id)}>{empty.action2}</button>{/if}
  </div>
{:else}
  {#if waitingLine}
    <button type="button" class="waiting-line" onclick={() => onwaiting?.()}>
      <svg class="lock" viewBox="0 0 24 24" aria-hidden="true"><path d={LOCK} /></svg>{waitingLine}
    </button>
  {/if}
  <div class="list group" role="listbox" tabindex="0" aria-label={t('itemList.items')} aria-multiselectable={selecting} bind:this={list} onkeydown={key}>
    {#each items as item (item.ref.source + item.ref.id)}
      <div
        class="row"
        class:waiting={item.locked}
        role="option"
        tabindex="-1"
        aria-label={item.locked ? `${item.title}, ${t('locked.badge')}` : undefined}
        aria-selected={selected?.id === item.ref.id}
        class:checked={selecting && checked.has(keyOf(item))}
        onclick={(e) => rowClick(item, e)}
        ondblclick={() => { if (!selecting && !item.locked) onopen(item.ref); }}
        oncontextmenu={(e) => { e.preventDefault(); onselect(item.ref); onmenu(item, { x: e.clientX, y: e.clientY }); }}
        onkeydown={() => {}}
      >
        {#if selecting}
          <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
          <input type="checkbox" class="tick" aria-label={t('bulk.check', { title: item.title })}
            checked={checked.has(keyOf(item))} onclick={(e) => { e.stopPropagation(); e.preventDefault(); oncheck?.(item, { shift: e.shiftKey, ctrl: true }); }} />
        {/if}
        {#if item.locked}
          <!-- Waiting for Pro: the row's content is blurred and hidden from assistive tech (the row's name says
               "<title>, Pro required"); one clear pill sits on top. The detail pane still shows the metadata. -->
          <span class="veil" aria-hidden="true">
            <ItemTile kind={item.ref.kind} origin={item.origin} icon={item.icon} choice={item.icon_choice} />
            <span class="text">
              <span class="title">{item.favorite ? '★ ' : ''}{item.title}</span>
              <span class="sub">{item.username || item.kind_label}</span>
            </span>
            <span class="meta"><span class="target">{item.target}</span></span>
          </span>
          <span class="pill" aria-hidden="true"><svg class="lock" viewBox="0 0 24 24"><path d={LOCK} /></svg><span class="label">{t('locked.badge')}</span></span>
        {:else}
          <ItemTile kind={item.ref.kind} origin={item.origin} icon={item.icon} choice={item.icon_choice} />
          <span class="text">
            <span class="title">{item.favorite ? '★ ' : ''}{item.title}</span>
            <span class="sub">{item.username || item.kind_label}</span>
          </span>
          {#if oncopyfield && isSelected(item) && item.ref.source === 'credential'}
            <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
            <span class="copy" onclick={(e) => e.stopPropagation()} ondblclick={(e) => e.stopPropagation()}>
              {#if item.username}<Button label={t('itemList.copyUser')} onclick={() => oncopyfield(item.ref, 'username')} />{/if}
              <Button label={t('itemMenu.copyPassword')} onclick={() => oncopyfield(item.ref, 'password')} />
            </span>
          {:else}
            <span class="meta">
              {#if item.flag}<span class="flag {item.flag}">{t(FLAG[item.flag])}</span>{/if}
              <span class="target">{item.target}</span>
            </span>
          {/if}
        {/if}
      </div>
    {/each}
  </div>
{/if}

<style>
  .list { margin: 0 14px; overflow-y: auto; min-height: 0; outline: none; }
  .list:focus-visible { box-shadow: 0 0 0 2px var(--link); }
  .row {
    display: flex; align-items: center; gap: 10px; padding: 8px 12px; cursor: pointer;
    border-top: 1px solid var(--separator);
  }
  .row:first-child { border-top: none; }
  /* The scrolling list clips an outline drawn outside the row, leaving only its top and bottom edges: draw it inside. */
  .row:focus-visible { outline-offset: -2px; }
  .row:hover { background: var(--glass); }
  .row[aria-selected="true"] { background: var(--glass-hover); }
  .row.checked { background: color-mix(in srgb, var(--accent) 14%, transparent); }
  .tick { margin: 0; flex-shrink: 0; cursor: pointer; }
  .text { flex: 1; min-width: 0; display: grid; }
  .title, .sub, .target { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sub { color: var(--text-muted); font-size: 12.5px; }
  .meta { display: grid; justify-items: end; max-width: 40%; font-size: 12px; color: var(--text-faint); }
  .copy { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 6px; flex-shrink: 0; max-width: 60%; }
  .copy :global(.btn) { height: 26px; padding: 0 10px; font-size: 12px; }
  .flag { font-size: 11px; padding: 1px 7px; border-radius: 9px; background: rgba(255, 120, 100, 0.16); color: var(--danger); }
  /* Waiting for Pro: same box as a normal row (no layout shift), content blurred past reading, one clear pill. */
  .row.waiting { position: relative; }
  .veil { flex: 1; min-width: 0; display: flex; align-items: center; gap: 10px; filter: blur(6px);
    user-select: none; -webkit-user-select: none; pointer-events: none; }
  /* "Pro required": a frosted capsule over the blurred row, 60% of its width (at most 320px), with the lock on an
     accent disc and the text beside it, centred together. */
  .pill { position: absolute; left: 50%; top: 50%; transform: translate(-50%, -50%); display: inline-flex;
    align-items: center; justify-content: center; gap: 8px; height: 28px; padding: 0 12px; box-sizing: border-box;
    width: min(60%, 320px); border-radius: 999px; font-size: 12.5px; font-weight: 600; letter-spacing: 0.01em;
    white-space: nowrap; pointer-events: none; user-select: none; -webkit-user-select: none; color: var(--text);
    background: linear-gradient(var(--glass-hover), var(--glass-hover)),
      color-mix(in srgb, var(--wash-base-opaque) 60%, transparent);
    border: 1px solid var(--glass-border); backdrop-filter: blur(14px) saturate(170%);
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22), inset 0 1px 0 var(--glass-highlight); }
  .pill .label { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .pill .lock { width: 20px; height: 20px; padding: 4.5px; box-sizing: border-box; border-radius: 50%;
    background: var(--accent); color: var(--on-accent); box-shadow: 0 1px 3px rgba(0, 0, 0, 0.3); }
  @media (prefers-contrast: more) {
    .pill { background: var(--wash-base-opaque); border-color: currentColor; box-shadow: none; backdrop-filter: none; }
  }
  @media (forced-colors: active) {
    .veil { filter: none; visibility: hidden; } /* forced colours may undo the blur: hide the text instead */
    .pill { background: Canvas; color: CanvasText; border-color: CanvasText; forced-color-adjust: none;
      backdrop-filter: none; box-shadow: none; }
    .pill .lock { background: none; color: CanvasText; box-shadow: none; }
  }
  .lock { width: 12px; height: 12px; flex-shrink: 0; }
  .lock path { fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
  .waiting-line { display: flex; align-items: center; gap: 6px; margin: 0 14px 6px; padding: 6px 12px; border: none;
    border-radius: 10px; background: var(--glass); color: var(--link); font: inherit; font-size: 12.5px; text-align: left; cursor: pointer; }
  .empty { padding: 48px 24px; text-align: center; color: var(--text-muted); }
  .empty h2 { margin: 0 0 6px; color: var(--text); font: 600 17px var(--font-display); }
  .link { background: none; border: none; color: var(--link); cursor: pointer; padding: 6px; }
</style>
