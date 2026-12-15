<script>
  /** Schema-driven editor for every typed item kind. Protected fields are write-only. */
  import { dialog } from '../lib/dialog.js';
  import ErrorLogLink from './ErrorLogLink.svelte';
  import { tick } from 'svelte';
  import { call } from '../lib/api.js';
  import { t } from '../lib/i18n.svelte.js';
  import { okOrToast, toast } from '../lib/toast.js';
  import Button from './Button.svelte';
  import AgentExposureNotice from './AgentExposureNotice.svelte';
  import Modal from './Modal.svelte';

  let { kind, ref = null, onclose } = $props();

  let schema = $state(null);
  let title = $state('');
  let tags = $state('');
  let favorite = $state(false);
  let values = $state({});
  let secrets = $state({});
  let present = $state({});
  let cleared = $state([]);
  let revision = $state(null);
  let busy = $state(false);
  let error = $state('');
  // "AI agents may use this item": a device setting (not item data), saved at once; only for kinds with secrets.
  let agents = $state(null);
  // Custom fields (every kind but documents and passkeys). A stored hidden value never reaches the page:
  // its row is `kept` and an empty box sends value null, which keeps it; typing a value replaces it.
  let rows = $state([]);
  let removed = $state([]);
  let limits = $state({ rows: 50, name: 100, value: 4096 });
  let checked = $state(false);

  function rowError(row) {
    const name = (row.name ?? '').trim();
    if (!name && (checked || row.value)) return t('customFields.nameRequired');
    if (name.length > limits.name) return t('customFields.nameTooLong', { max: limits.name });
    if ((row.value ?? '').length > limits.value) return t('customFields.valueTooLong', { max: limits.value });
    return '';
  }
  const rowErrors = $derived(rows.map(rowError));

  function addRow() {
    if (rows.length >= limits.rows) return;
    rows = [...rows, { index: null, name: '', value: '', hidden: true, kept: false }];
  }

  function removeRow(i) {
    const row = rows[i];
    if (row.index !== null) removed = [...removed, row.index];
    rows = rows.filter((_, j) => j !== i);
  }

  const forget = () => { secrets = {}; rows = []; };

  // The item the form was loaded from: save writes to this one only, never to a ref passed in later.
  let loaded = null;
  // The form as loaded, to tell whether anything was changed since.
  let baseline = '';
  const snapshot = () => JSON.stringify({ title, tags, favorite, values, rows });
  const dirty = () => baseline !== snapshot() || Object.values(secrets).some(Boolean) || cleared.length > 0 || removed.length > 0;

  $effect(() => {
    // Read the props before the first await: one editor instance belongs to one item (Home keys it).
    const itemKind = kind, itemRef = ref;
    (async () => {
      const result = await call('typed_schema');
      if (!okOrToast(result, t('typedEditor.couldNotOpenEditor'))) { onclose(null); return; }
      // The form shows once schema is set: set it only after the item is filled in, so nothing empty shows
      // behind a master-password prompt that typed_open may be waiting on.
      const found = result.kinds.find((k) => k.kind === itemKind) ?? null;
      if (!found) { onclose(null); return; }
      if (result.custom_field_limits) limits = { ...result.custom_field_limits };
      if (itemRef) {
        const item = await call('typed_open', itemRef);
        if (!okOrToast(item, t('typedEditor.couldNotOpenItem'))) { onclose(null); return; }
        title = item.title;
        tags = (item.tags ?? []).join(', ');
        favorite = item.favorite;
        values = { ...item.values };
        present = { ...item.protected_present };
        revision = item.revision;
        rows = (item.custom_fields ?? []).map((row) => ({ index: row.index, name: row.name,
          value: row.value ?? '', hidden: row.hidden === true, kept: row.value === null || row.value === undefined }));
        if (itemRef.id) {
          const state = await call('developer_agent_item_get', itemRef.id);
          agents = state.ok && state.available ? { allowed: state.allowed === true } : null;
        }
      }
      schema = found;
      loaded = { kind: itemKind, ref: itemRef };
      await tick(); // selects write their first option back on mount
      baseline = snapshot();
    })();
  });

  // "Discard your changes?" in the app's own dialog. While it is open, another close request (Escape, Cancel,
  // Home opening another item) is turned down instead of asking a second time.
  let asking = $state(null); // the pending answer's resolve
  function answerDiscard(yes) {
    const resolve = asking;
    asking = null;
    resolve?.(yes);
  }

  /** Before Home puts another item in this editor's place: ask about unsaved changes, then drop typed secrets. */
  export async function release() {
    if (asking) return false;
    if (loaded && dirty() && !(await new Promise((resolve) => { asking = resolve; }))) return false;
    forget();
    return true;
  }

  async function cancel() {
    if (await release()) onclose(null);
  }

  async function setAgents(control) {
    const on = control.checked;
    const result = await call('developer_agent_item_set', ref.id, on);
    if (!okOrToast(result, t('settings.error.notSaved'))) { control.checked = agents.allowed; return; }
    agents = { allowed: result.allowed === true };
  }

  const tagList = () => tags.split(',').map((t) => t.trim()).filter(Boolean);

  async function save() {
    if (busy || !loaded) return;
    const { kind, ref } = loaded;
    error = '';
    if (schema?.custom_fields) {
      checked = true;
      const first = rows.map(rowError).find(Boolean);
      if (first) { error = first; return; }
      if (rows.length > limits.rows) { error = t('customFields.tooMany', { max: limits.rows }); return; }
    }
    busy = true;
    let result;
    if (kind === 'document' && !ref) {
      result = await call('doc_create', title, values.description ?? '');
    } else {
      const protectedValues = Object.fromEntries(Object.entries(secrets).filter(([, v]) => v));
      const data = { title, tags: tagList(), favorite, values: { ...values }, protected: protectedValues, clear: cleared, revision };
      if (schema.custom_fields) {
        data.custom_fields = rows.map((row) => ({
          ...(row.index !== null ? { index: row.index } : {}), name: row.name.trim(),
          value: row.kept && row.value === '' ? null : row.value, hidden: row.hidden,
        }));
        data.custom_fields_removed = [...removed];
      }
      result = await call('typed_save', ref, kind, data);
    }
    busy = false;
    // Typed secrets stay in the form after a failed save so they need not be retyped.
    if (result.ok) { forget(); toast(t('typedEditor.saved', { kind: schema.label })); onclose(result.ref); return; }
    if (result.error.code !== 'cancelled') error = result.error.message;
  }

  function keys(event) {
    if (event.key === 's' && event.ctrlKey) { event.preventDefault(); save(); }
    if (event.key === 'Escape') { event.preventDefault(); cancel(); }
  }
</script>

<div class="sheet glass" role="dialog" aria-modal="true" use:dialog aria-label={ref ? t('typedEditor.editItem') : t('typedEditor.newItem')} tabindex="-1" onkeydown={keys}>
  {#if schema}
    <header><h2>{(ref ? schema.edit_title : schema.new_title) ?? t(ref ? 'typedEditor.editTitle' : 'typedEditor.newTitle', { kind: schema.label })}</h2></header>
    {#if ref?.id}<AgentExposureNotice id={ref.id} />{/if}
    {#if schema.note}<p class="note">{schema.note}</p>{/if}
    <div class="group">
      <label class="field"><span class="k">{t('typedEditor.title')}</span><input bind:value={title} /></label>
      <label class="field"><span class="k">{t('typedEditor.tags')}</span><input bind:value={tags} placeholder={t('typedEditor.tagsPlaceholder')} /></label>
      <label class="field"><span class="k">{t('typedEditor.favorite')}</span><input type="checkbox" bind:checked={favorite} /></label>
    </div>
    <div class="section-label">{t('typedEditor.details')}</div>
    <div class="group">
      {#each schema.fields as field (field.name)}
        <label class="field" class:tall={field.type === 'multiline'}>
          <span class="k">{field.label}</span>
          {#if field.protected}
            <input type="password" autocomplete="off" bind:value={secrets[field.name]}
              placeholder={present[field.name] && !cleared.includes(field.name) ? t('typedEditor.savedReplace') : ''} />
            {#if present[field.name] && !cleared.includes(field.name)}
              <button type="button" class="text-btn" onclick={() => (cleared = [...cleared, field.name])}>{t('typedEditor.clear')}</button>
            {/if}
          {:else if field.type === 'multiline'}
            <textarea bind:value={values[field.name]}></textarea>
          {:else if field.type === 'checkbox'}
            <input type="checkbox" bind:checked={values[field.name]} />
          {:else if field.type === 'select'}
            <select bind:value={values[field.name]}>
              {#each field.options as option (option)}<option value={option}>{option || '—'}</option>{/each}
            </select>
          {:else}
            <input bind:value={values[field.name]} placeholder={field.type === 'date' ? t('typedEditor.dateFormat') : ''} />
          {/if}
        </label>
      {/each}
    </div>
    {#if schema.custom_fields}
      <div class="section-label">{t('loginMore.customFields')}</div>
      <div class="group custom">
        {#each rows as row, i (i)}
          <div class="row">
            <input class="name" aria-label={t('loginMore.fieldName')} bind:value={row.name} aria-invalid={rowErrors[i] ? 'true' : undefined} />
            <input class="value" aria-label={t('loginMore.valueOf', { name: row.name })} autocomplete="off"
              type={row.hidden ? 'password' : 'text'} bind:value={row.value}
              placeholder={row.kept ? t('typedEditor.savedReplace') : ''} />
            <label class="muted"><input type="checkbox" bind:checked={row.hidden} /> {t('loginMore.hidden')}</label>
            <button type="button" class="text-btn" onclick={() => removeRow(i)}>{t('loginMore.remove')}</button>
          </div>
          {#if rowErrors[i]}<p class="error row-error" role="alert">{rowErrors[i]}</p>{/if}
        {/each}
        <div class="row actions">
          <span class="hint">{rows.length >= limits.rows ? t('customFields.tooMany', { max: limits.rows }) : t('loginMore.fieldsHint')}</span>
          <button type="button" class="text-btn" disabled={rows.length >= limits.rows} onclick={addRow}>{t('loginMore.addField')}</button>
        </div>
      </div>
    {/if}
    {#if agents}
      <div class="group">
        <label class="field"><span class="k">{t('typedEditor.aiAgents')}</span>
          <input type="checkbox" role="switch" aria-label={t('typedEditor.aiAgents')} checked={agents.allowed}
            onchange={(e) => setAgents(e.currentTarget)} /></label>
      </div>
      <p class="note hint">{t('typedEditor.aiAgentsHint')}</p>
    {/if}
    {#if error}<p class="error" role="alert">{error}<ErrorLogLink text={error} /></p>{/if}
    <footer>
      <span class="keys" aria-hidden="true">{t('loginEditor.keysHint')}</span>
      <Button label={t('common.cancel')} onclick={cancel} />
      <Button label={kind === 'document' && !ref ? t('typedEditor.chooseSave') : t('typedEditor.save')} variant="primary" busy={busy} busyLabel={t('typedEditor.saving')} onclick={save} />
    </footer>
  {/if}
</div>
{#if asking}
  <Modal title={t('loginEditor.discard')} allowLabel={t('loginEditor.discardAction')} denyLabel={t('loginEditor.keepEditing')} danger
    onanswer={answerDiscard} />
{/if}

<style>
  .sheet {
    position: absolute; inset: 10px 10px 10px auto; width: min(560px, calc(100% - 20px)); z-index: 30;
    border-radius: 18px; padding: 16px 18px; overflow-y: auto;
    background: color-mix(in srgb, var(--wash-base-opaque) 86%, transparent);
  }
  h2 { margin: 0 0 6px; font: 600 17px var(--font-display); }
  .note { color: var(--text-muted); margin: 0 0 8px; font-size: 12.5px; }
  .note.hint { margin: 6px 4px 0; }
  .field { display: flex; align-items: center; gap: 10px; padding: 9px 14px; min-height: 42px; }
  .field + .field { border-top: 1px solid var(--separator); }
  .field.tall { align-items: flex-start; }
  .k { width: 150px; flex-shrink: 0; color: var(--text-muted); font-size: 13px; }
  input:not([type="checkbox"]), textarea, select { flex: 1; min-width: 0; background: none; border: none; outline: none; user-select: text; }
  select { background: var(--group); border-radius: 6px; padding: 4px; }
  input::placeholder { color: var(--text-faint); }
  textarea { min-height: 90px; resize: vertical; }
  .text-btn { background: none; border: none; color: var(--link); cursor: pointer; }
  .error { color: var(--danger); margin: 8px 2px 0; }
  .row { display: flex; align-items: center; gap: 8px; padding: 8px 14px; min-height: 40px; }
  .row + .row { border-top: 1px solid var(--separator); }
  .row .name { flex: 0 0 140px; }
  .row .value { flex: 1; }
  .row-error { margin: 0 14px 6px; font-size: 12.5px; }
  .muted, .hint { color: var(--text-muted); font-size: 12.5px; }
  .actions .hint { margin-right: auto; }
  .text-btn:disabled { color: var(--text-faint); cursor: default; }
  footer { display: flex; justify-content: flex-end; align-items: center; gap: 8px; margin-top: 12px; }
  .keys { margin-right: auto; color: var(--text-muted); font-size: 12px; }
</style>
