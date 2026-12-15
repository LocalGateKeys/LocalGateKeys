<script>
  /** The unlocked home screen: sidebar | list | detail, with sheets for editor, generator, palette, new item. */
  import { t, formatNumber } from '../lib/i18n.svelte.js';
  import Chips from '../components/Chips.svelte';
  import SortMenu from '../components/SortMenu.svelte';
  import DetailPane from '../components/DetailPane.svelte';
  import Generator from '../components/Generator.svelte';
  import CodesCard from '../components/CodesCard.svelte';
  import ItemList from '../components/ItemList.svelte';
  import ItemMenu from '../components/ItemMenu.svelte';
  import ItemCollectionsSheet from '../components/ItemCollectionsSheet.svelte';
  import LoginEditor from '../components/LoginEditor.svelte';
  import NewItem from '../components/NewItem.svelte';
  import Overview from '../components/Overview.svelte';
  import Palette from '../components/Palette.svelte';
  import Sidebar from '../components/Sidebar.svelte';
  import StatusLine from '../components/StatusLine.svelte';
  import BackupBanner from '../components/BackupBanner.svelte';
  import PhraseReminder from '../components/PhraseReminder.svelte';
  import TopBar from '../components/TopBar.svelte';
  import TrashPage from '../components/TrashPage.svelte';
  import TypedEditor from '../components/TypedEditor.svelte';
  import SecurityPage from '../components/SecurityPage.svelte';
  import HealthPage from '../components/HealthPage.svelte';
  import MasterSheet from '../components/MasterSheet.svelte';
  import RecoveryPage from '../components/RecoveryPage.svelte';
  import UnlockingPage from '../components/UnlockingPage.svelte';
  import Modal from '../components/Modal.svelte';
  import SettingsPage from '../components/SettingsPage.svelte';
  import LicencePage from '../components/LicencePage.svelte';
  import ConnectionsPage from '../components/ConnectionsPage.svelte';
  import PasskeyDoctorPage from '../components/PasskeyDoctorPage.svelte';
  import HygienePage from '../components/HygienePage.svelte';
  import PrivacyProofPage from '../components/PrivacyProofPage.svelte';
  import DeveloperPage from '../components/DeveloperPage.svelte';
  import ProfilesPage from '../components/ProfilesPage.svelte';
  import BackupPasswordSheet from '../components/BackupPasswordSheet.svelte';
  import TotpLockSheet from '../components/TotpLockSheet.svelte';
  import SyncPage from '../components/SyncPage.svelte';
  import SyncStatusPage from '../components/SyncStatusPage.svelte';
  import SyncPill from '../components/SyncPill.svelte';
  import ImportSheet from '../components/ImportSheet.svelte';
  import ExportSheet from '../components/ExportSheet.svelte';
  import TransferSheet from '../components/TransferSheet.svelte';
  import ShareSheet from '../components/ShareSheet.svelte';
  import IncomingSheet from '../components/IncomingSheet.svelte';
  import PhoneBackupSheet from '../components/PhoneBackupSheet.svelte';
  import ImportExportMenu from '../components/ImportExportMenu.svelte';
  import WorkspacePages from '../components/WorkspacePages.svelte';
  import OnboardingPage from '../components/OnboardingPage.svelte';
  import DesktopSheet from '../components/DesktopSheet.svelte';
  import QuickAccess from '../components/QuickAccess.svelte';
  import ScanSheet from '../components/ScanSheet.svelte';
  import BulkBar from '../components/BulkBar.svelte';
  import BulkCollectionsSheet from '../components/BulkCollectionsSheet.svelte';
  import { call, on } from '../lib/api.js';
  import { notice, okOrToast, toast } from '../lib/toast.js';

  let { vault } = $props();

  let nav = $state(null);
  let filter = $state(null);
  let chip = $state(null);
  let query = $state('');
  let list = $state(null);
  let selected = $state(null);
  let itemList = $state();
  let overview = $state(null);
  let status = $state(null);
  let quick = $state(false);
  let sheet = $state(null); // {kind: 'editor', ref, draft?} | {kind: 'scan'} | {kind: 'generator'} | {kind: 'palette'} | {kind: 'new'}
  let menu = $state(null);
  let collectionsFor = $state(null); // the item menu's Collections picker (items waiting for Pro)
  let searchInput = $state();
  let searchTimer = null;
  let seq = 0;
  // Select mode: ticked rows by "source:id", the anchor row for Shift-click ranges, and the open bulk dialogs.
  let selecting = $state(false);
  let checked = $state(new Set());
  let anchor = $state(null);
  let bulkConfirm = $state(null); // { kind: 'delete' | 'favorite' | 'unfavorite' | 'export', count }
  let bulkMove = $state(null);
  let bulkBusy = false;
  const refKey = (ref) => `${ref.source}:${ref.id}`;
  const checkedItems = $derived((list?.items ?? []).filter((item) => checked.has(refKey(item.ref))));

  async function refresh() {
    const mine = ++seq;
    const [items, navResult] = await Promise.all([call('items_list', filter, chip, query), call('nav_get')]);
    if (mine !== seq) return;
    if (items.ok) {
      list = items;
      if (selected && !items.items.some((i) => i.ref.id === selected.id)) selected = null;
      if (checked.size) {
        const shown = new Set(items.items.map((i) => refKey(i.ref)));
        checked = new Set([...checked].filter((key) => shown.has(key)));
      }
    }
    if (navResult.ok) nav = navResult;
  }

  // The overview (and the codes grid) folded to one summary line; remembered on this device by the bridge.
  let overviewCollapsed = $state(false);
  async function toggleOverview(next) {
    overviewCollapsed = next;
    await call('overview_collapsed_set', next); // a failed save still applies until the app closes
  }

  async function refreshOverview() {
    const [result, setup] = await Promise.all([call('overview_get'), call('onboarding_card')]);
    if (result.ok) {
      overview = result;
      if (typeof result.collapsed === 'boolean') overviewCollapsed = result.collapsed;
    }
    setupCard = setup.ok && setup.card ? setup : null;
  }

  // "Setup 3 of 5" chip in the filter row: the setup steps left, until they are done or the chip is hidden.
  let setupCard = $state(null);
  function openSetup() { replacing = true; push({ kind: 'onboarding', action: 'onboarding_clicked' }, refreshOverview); replacing = false; }
  async function hideSetupCard() {
    const result = await call('onboarding_hide');
    if (okOrToast(result, t('home.cardNotHidden'))) setupCard = null;
  }

  async function refreshStatus() {
    const result = await call('status_get');
    if (result.ok) status = result;
  }

  // One-time Windows Hello offer after a password unlock (classic window behaviour).
  let offer = $state(null);
  $effect(() => { call('hello_offer').then((r) => { if (r.ok && r.offer) offer = r; }); });

  async function answerOffer(value) {
    const accepted = value?.choice === 'allow' || value === true;
    offer = null;
    await call('hello_offer_answer', accepted);
    if (accepted) push({ kind: 'unlocking', startHello: true });
  }

  $effect(() => {
    let after = null;
    try { after = JSON.parse(window.sessionStorage.getItem('lgk.afterUnlock') ?? 'null'); window.sessionStorage.removeItem('lgk.afterUnlock'); } catch { /* optional */ }
    if (after?.route) route(after.route, after.params ?? {});
  });

  $effect(() => {
    const open = (event) => route(event.detail.route, event.detail.params ?? {});
    window.addEventListener('lgk-route', open);
    return () => window.removeEventListener('lgk-route', open);
  });

  $effect(() => {
    refresh();
    refreshOverview();
    refreshStatus();
    const offs = [
      on('items.changed', () => { refresh(); refreshOverview(); }),
      on('autolock.tick', refreshStatus),
      // Sidebar names and status text are built in Python, in the language at fetch time: fetch them again.
      on('language_changed', () => { refresh(); refreshStatus(); refreshOverview(); }),
    ];
    return () => offs.forEach((off) => off());
  });

  function setFilter(token) { filter = token; chip = null; refresh(); }
  function setChip(value) { chip = value; refresh(); }
  function searched() { clearTimeout(searchTimer); searchTimer = setTimeout(refresh, 120); }
  async function setSort(option, favoritesFirst) {
    const result = await call('items_sort_set', option, favoritesFirst);
    if (okOrToast(result, t('home.sortNotChanged'))) refresh();
  }
  async function dismissImportCard() {
    const result = await call('import_card_dismiss');
    if (okOrToast(result, t('home.cardNotHidden'))) refresh();
  }
  function clearAll() { filter = null; chip = null; query = ''; refresh(); }

  function emptyAction(action) {
    if (action === 'clear_filters') clearAll();
    else if (action === 'new_item') replaceSheet({ kind: 'new' });
    else if (action === 'import') route('import');
  }

  // An editor belongs to one item (keyed on its sheet below). Replacing it asks before unsaved changes are
  // dropped and closes its draft, so the next item never gets the old form or a leftover draft.
  let editor = $state();
  async function replaceSheet(next) {
    if ((sheet?.kind === 'editor' || sheet?.kind === 'typed') && editor && !(await editor.release())) return false;
    sheet = next;
    return true;
  }

  function openItem(ref) {
    selected = ref;
    const open = sheet?.kind === 'editor' || sheet?.kind === 'typed' ? sheet.ref : null;
    if (open && open.source === ref.source && open.id === ref.id) return; // already open: keep its edits
    if (ref.source === 'credential') replaceSheet({ kind: 'editor', ref });
    else if (ref.source === 'typed') replaceSheet({ kind: 'typed', ref, itemKind: ref.kind });
  }

  // Pages open in the content pane, right of the sidebar (which stays visible). Pages opened from a page stack:
  // closing one returns to the page that opened it. A sidebar entry replaces the whole stack instead.
  let pages = $state([]);
  const page = $derived(pages.length ? pages[pages.length - 1] : null);
  let afterClose = [];
  let forward = []; // pages popped with Back, for Ctrl+]
  let pageIds = 0;
  let replacing = false;
  function push(next, refresh = null) {
    forward = [];
    if (replacing && !OVERLAYS.has(next.kind)) {
      pages = [{ ...next, id: ++pageIds }];
      afterClose = [refresh];
      return;
    }
    // Opening a page that is already open goes back to it instead of stacking a second copy.
    const existing = pages.findIndex((p) => p.kind === next.kind);
    if (existing !== -1) {
      pages = [...pages.slice(0, existing), { ...pages[existing], ...next, id: pages[existing].id }];
      afterClose = afterClose.slice(0, existing + 1);
      return;
    }
    afterClose.push(refresh);
    pages = [...pages, { ...next, id: ++pageIds }];
  }
  // Password prompts stay real dialogs over the window; every other page fills the content pane.
  const OVERLAYS = new Set(['master', 'backup-password', 'totp-lock']);
  const panePages = $derived(pages.filter((p) => !OVERLAYS.has(p.kind)));
  const PAGE_OPEN = Symbol('page open'); // no filter entry is current while a page fills the pane
  const panePage = $derived(panePages.length ? panePages[panePages.length - 1] : null);
  function pop() {
    const gone = pages[pages.length - 1];
    pages = pages.slice(0, -1);
    const refresh = afterClose.pop();
    if (gone && !OVERLAYS.has(gone.kind)) forward = [...forward, { page: gone, refresh }];
    if (refresh) refresh();
  }
  function goForward() {
    const next = forward[forward.length - 1];
    if (!next) return;
    forward = forward.slice(0, -1);
    pages = [...pages, next.page];
    afterClose.push(next.refresh);
  }
  function closePages() { pages = []; afterClose = []; forward = []; }
  // Which sidebar action the open page belongs to, so its entry stays highlighted.
  // Pages without their own Tools entry light up the entry they are reached from (Licence: Settings > Plan).
  const PAGE_ACTIONS = { security: 'security_health_clicked', health: 'security_health_clicked', settings: 'settings_clicked',
    licence: 'settings_clicked', connections: 'connections_clicked', sync: 'sync_clicked', 'import-menu': 'import_export_clicked',
    import: 'import_export_clicked', export: 'import_export_clicked', 'sync-status': 'sync_clicked', transfer: 'import_export_clicked',
    onboarding: 'onboarding_clicked', trash: 'trash_clicked', scan: 'import_export_clicked', 'phone-backup': 'import_export_clicked',
    incoming: 'import_export_clicked' };
  const WORKSPACE_ACTIONS = { reminders: 'reminders_clicked', activity: 'security_health_clicked', shortcuts: 'show_shortcuts_clicked',
    collections: 'collections_clicked' };
  const activeActions = $derived(panePages.map((p) => p.action ?? (p.kind === 'workspace' ? WORKSPACE_ACTIONS[p.which] : PAGE_ACTIONS[p.kind]))
    .filter(Boolean));
  // The generator belongs to the view it was opened over: moving to another sidebar entry closes it.
  // (Editors stay open, so unsaved changes are never dropped by a sidebar click.)
  function closeGenerator() { if (sheet?.kind === 'generator') sheet = null; }
  function sidebarAction(action) {
    closeGenerator();
    const before = pageIds;
    replacing = true;
    try { navAction(action); } finally { replacing = false; }
    if (pages.length && pages[0].id > before) pages[0].action = action;
  }
  function sidebarFilter(token) { closeGenerator(); closePages(); setFilter(token); }
  let update = $state(null);
  const updateText = $derived(update ? (update.unsupported ? update.message + '\n\n' : '') + t('home.updateText', { current: update.current, latest: update.latest }) + (update.note ? '\n\n' + update.note : '') : '');

  // After unlock: an old build suggests an update check (no network until the user says yes).
  let reminder = $state(null);
  // Otherwise, from the third unlock: ask once for a Microsoft Store rating.
  let ratePrompt = $state(null);
  // Before both, in the last installer build: LocalGateKeys has moved to the Microsoft Store.
  let storeMove = $state(null);
  $effect(() => {
    call('store_move_notice').then(async (m) => {
      if (m?.ok && m.due) { storeMove = m; return; }
      const r = await call('updates_reminder');
      if (r.ok && r.due) { reminder = r; return; }
      const rate = await call('rating_prompt');
      if (rate.ok && rate.due) ratePrompt = rate;
    });
  });
  async function storeMoveAnswer(yes) {
    storeMove = null;
    const result = await call('store_move_answer', yes);
    if (!result.ok) toast(result.error.message, '', 'error');
  }
  async function openStore() {
    const result = await call('store_move_open');
    if (!result.ok) toast(result.error.message, '', 'error');
  }
  function reminderAnswer(yes) {
    reminder = null;
    if (yes) checkUpdates(); else call('updates_snooze');
  }
  async function rateAnswer(yes) {
    ratePrompt = null;
    const result = await call('rating_answer', yes);
    if (!result.ok) toast(result.error.message, '', 'error');
  }
  async function rate() {
    const result = await call('rating_open');
    if (!result.ok) toast(result.error.message, '', 'error');
  }

  async function checkUpdates() {
    const result = await call('updates_check');
    if (!result.ok) { if (result.error.code !== 'cancelled') toast(result.error.message, '', 'error'); return; }
    if (result.available) update = result;
    else toast(result.message, '', result.unsupported ? 'error' : 'info');
  }

  async function openRelease(yes) {
    update = null;
    if (!yes) return;
    const result = await call('updates_open_release');
    if (!result.ok) toast(result.error.message, '', 'error');
  }

  // The scheduled-backup password sheet (set, change, reset, rebind, confirm, remove); "dismiss" hides the upgrade notice.
  async function backupPassword(params, refresh) {
    if (params.mode === 'dismiss') {
      const result = await call('backup_notice_dismiss');
      if (!result.ok) toast(result.error.message, '', 'error');
      if (refresh) refresh();
      return;
    }
    push({ kind: 'backup-password', mode: params.mode ?? 'set' }, refresh);
  }

  function route(target, params = {}, refresh = null) {
    if (target === 'security') push({ kind: 'security' }, refresh);
    else if (target === 'health') push({ kind: 'health', filter: params.filter ?? null, scanAll: !!params.scan_all }, refresh);
    else if (target === 'rate') rate();
    else if (target === 'store-move') openStore();
    else if (target === 'master') push({ kind: 'master' }, refresh);
    else if (target === 'recovery') push({ kind: 'recovery', initial: params.initial ?? null }, refresh);
    else if (target === 'hello' || target === 'face') push({ kind: 'unlocking', startHello: !!params.startHello }, refresh);
    else if (target === 'settings') push({ kind: 'settings', section: params.section ?? null }, refresh);
    else if (target === 'licence') push({ kind: 'licence' }, refresh);
    else if (target === 'connections') push({ kind: 'connections' }, refresh);
    else if (target === 'passkey-doctor') push({ kind: 'passkey-doctor' }, refresh);
    else if (target === 'hygiene') push({ kind: 'hygiene' }, refresh);
    else if (target === 'privacy-proof') push({ kind: 'privacy-proof' }, refresh);
    else if (target === 'developer') push({ kind: 'developer' }, refresh);
    else if (target === 'profiles' || target === 'switch-profile') push({ kind: 'profiles' }, refresh);
    else if (target === 'updates' || target === 'check-updates') checkUpdates();
    else if (target === 'backup_password') backupPassword(params, refresh);
    else if (target === 'totp_lock') push({ kind: 'totp-lock', collectionId: null, collectionName: '', initial: params.initial ?? null }, refresh);
    else if (target === 'totp_share_lock') push({ kind: 'totp-lock', collectionId: params.collection_id ?? null, collectionName: params.name ?? '', initial: params.initial ?? null }, refresh);
    else if (target === 'sync') push({ kind: 'sync' }, refresh);
    else if (target === 'sync-status') push({ kind: 'sync-status' }, refresh);
    else if (['reminders', 'activity', 'shortcuts', 'collections'].includes(target)) push({ kind: 'workspace', which: target }, refresh);
    else if (target === 'onboarding') push({ kind: 'onboarding' }, () => { refreshOverview(); if (refresh) refresh(); });
    else if (target === 'desktop-bind') push({ kind: 'desktop', token: params.token ?? null }, refresh);
    else if (target === 'new-item') replaceSheet({ kind: 'new' });
    else if (target === 'scan-qr') push({ kind: 'scan' }, refresh);
    else if (target === 'quick-access') quick = true;
    else if (target === 'import-menu') push({ kind: 'import-menu' }, refresh);
    else if (target === 'trash') push({ kind: 'trash' }, refresh);
    else if (target === 'import') push({ kind: 'import' }, refresh);
    else if (target === 'export') push({ kind: 'export' }, refresh);
    else if (target === 'transfer' || target === 'encrypted-transfer') push({ kind: 'transfer' }, refresh);
    else if (target === 'phone-backup') push({ kind: 'phone-backup' }, refresh);
    else if (target === 'incoming' || target === 'receive-share') push({ kind: 'incoming' }, refresh);
    else if (target === 'share-item') shareItem(params.ref ?? selected);
    else navAction(target);
  }

  const NAV_ROUTES = { security_health_clicked: 'security', settings_clicked: 'settings', licence_clicked: 'licence',
    connections_clicked: 'connections', sync_clicked: 'sync', import_export_clicked: 'import-menu',
    import_clicked: 'import', export_clicked: 'export', transfer_clicked: 'transfer', reminders_clicked: 'reminders',
    activity_clicked: 'activity', collections_clicked: 'collections', show_shortcuts_clicked: 'shortcuts', onboarding_clicked: 'onboarding',
    quick_access_clicked: 'quick-access', scan_qr_clicked: 'scan-qr' };

  function navAction(action) {
    if (action === 'trash_clicked') { route('trash'); return; }
    if (action === 'password_generator_clicked') { replaceSheet({ kind: 'generator' }); return; }
    if (NAV_ROUTES[action]) { route(NAV_ROUTES[action]); return; }
    toast(t('home.comingTitle'), t('home.comingText'));
  }

  function navigate(target, params = {}) {
    if (['security', 'health', 'master', 'recovery', 'settings', 'licence', 'connections', 'profiles',
      'switch-profile', 'check-updates', 'updates', 'sync', 'import', 'export', 'encrypted-transfer', 'reminders',
      'activity', 'onboarding', 'shortcuts', 'collections', 'sync-status'].includes(target)) route(target, params);
    else if (target === 'generator') replaceSheet({ kind: 'generator' });
    else if (target === 'new-item') replaceSheet({ kind: 'new' });
    else if (target === 'scan-qr') route('scan-qr');
    else if (target === 'trash') route('trash');
    else if (target === 'quick-access') quick = true;
    else if (target === 'devices-sync') route('connections');
    else if (target === 'sync-settings') route('sync');
    else if (target === 'share-item' || target === 'receive-share') route(target, params);
    else if (target === 'error-log') call('errorlog_open').then((r) => okOrToast(r, t('home.errorLogNotOpened')));
    else navAction(target);
  }

  function shareItem(ref) {
    if (!ref) { toast(t('home.selectFirst'), t('home.selectFirstText')); return; }
    push({ kind: 'share', item: { source: ref.source, id: ref.id, kind: ref.kind } });
  }

  // "Copy CLI reference" is offered only while command line access is on.
  async function openMenu(item, at) {
    const state = await call('developer_cli_get');
    menu = { item, at, cli: state?.ok === true && state.enabled === true };
  }

  async function menuPick(action) {
    const item = menu.item;
    const ref = item.ref;
    if (action === 'edit' || action === 'open') openItem(ref);
    else if (action === 'copy-cli-reference') {
      const result = await call('developer_copy_reference', ref.id, ref.source === 'credential' ? 'password' : '');
      if (okOrToast(result, t('home.notCopied'))) notice(result);
    } else if (action.startsWith('copy-')) {
      const result = await call('item_copy', ref, action.slice(5));
      if (okOrToast(result, t('home.notCopied'))) notice(result);
    } else if (action === 'open-website') okOrToast(await call('item_open_website', ref), t('home.websiteNotOpened'));
    else if (action === 'share') shareItem(ref);
    else if (action === 'favorite') {
      const result = await call('item_favorite', ref, !item.favorite);
      if (okOrToast(result)) toast(result.message);
    } else if (action === 'collections') collectionsFor = ref;
    else if (action === 'export') push({ kind: 'export', ids: [ref.id] }, refresh);
    else if (action === 'trash') {
      const result = await call('item_trash', ref);
      if (okOrToast(result, t('home.notTrashed'))) notice(result);
    }
  }

  // Typed items need the current catalog: offer the update first, as the classic window does.
  async function chooseNewKind(kind) {
    if (kind === 'web') { sheet = { kind: 'editor', ref: null }; return; }
    if (kind === 'scan-qr') { sheet = null; route('scan-qr'); return; }
    if (kind === 'desktop') { sheet = null; push({ kind: 'desktop' }); return; }
    const status = await call('catalog_status');
    if (!status.ok) { sheet = null; toast(status.error.message, '', 'error'); return; }
    if (status.needs_update) {
      const updated = await call('catalog_update');
      if (!updated.ok) { sheet = null; if (updated.error.code !== 'cancelled') toast(updated.error.message, '', 'error'); return; }
    }
    sheet = { kind: 'typed', ref: null, itemKind: kind };
  }

  // ----- select mode
  function startSelect() { selecting = true; anchor = null; }
  function exitSelect() { selecting = false; checked = new Set(); anchor = null; bulkConfirm = null; bulkMove = null; }
  function selectAll() { selecting = true; checked = new Set((list?.items ?? []).map((i) => refKey(i.ref))); }
  function deselectAll() { checked = new Set(); anchor = null; }
  // A plain or Ctrl-click toggles one row; Shift-click ticks the range from the last clicked row.
  function check(item, { shift }) {
    const items = list?.items ?? [];
    const index = items.findIndex((i) => refKey(i.ref) === refKey(item.ref));
    if (index < 0) return;
    selecting = true;
    const next = new Set(checked);
    if (shift && anchor !== null && anchor < items.length) {
      const [from, to] = anchor < index ? [anchor, index] : [index, anchor];
      for (const i of items.slice(from, to + 1)) next.add(refKey(i.ref));
    } else {
      const key = refKey(item.ref);
      if (next.has(key)) next.delete(key); else next.add(key);
      anchor = index;
    }
    checked = next;
    selected = item.ref;
  }

  // One bridge call and one vault save per bulk action; per-item refusals come back in result.results.
  async function bulkCall(method, items, ...args) {
    const result = await call(method, items.map((item) => item.ref), ...args);
    if (!result?.ok) {
      if (result?.error?.code !== 'cancelled') toast(result?.error?.message ?? '', '', 'error');
      return null;
    }
    const errors = result.results.filter((row) => !row.ok).map((row) => row.error ?? '');
    if (errors.length) toast(t('bulk.failed', { count: errors.length, number: formatNumber(errors.length) }), errors[0], 'error');
    return result;
  }

  // The bridge asks the one "Delete N items?" question itself, so the page does not ask first.
  async function bulkTrash() {
    bulkConfirm = null;
    if (bulkBusy) return;
    bulkBusy = true;
    const result = await bulkCall('items_trash', checkedItems);
    bulkBusy = false;
    if (!result) return;
    if (result.done) {
      const ids = result.undo?.ids ?? [];
      notice({ message: t('bulk.deleted', { count: result.done, number: formatNumber(result.done) }), undo: ids.length ? { ids } : null });
    }
    checked = new Set();
    refresh();
  }

  async function bulkFavorite(value) {
    if (bulkBusy) return;
    const items = checkedItems.filter((item) => !!item.favorite !== value);
    let n = 0;
    if (items.length) {
      bulkBusy = true;
      const result = await bulkCall('items_favorite', items, value);
      bulkBusy = false;
      if (!result) return;
      n = result.done;
    }
    toast(t(value ? 'bulk.favorited' : 'bulk.unfavorited', { count: n, number: formatNumber(n) }));
    refresh();
  }

  function bulkAction(action) {
    const items = checkedItems;
    if (!items.length) return;
    if (action === 'move') { bulkMove = items.map((item) => item.ref); return; }
    if (action === 'delete') { bulkTrash(); return; }
    let count = items.length;
    if (action === 'favorite' || action === 'unfavorite') {
      count = items.filter((item) => !!item.favorite !== (action === 'favorite')).length;
      if (!count) { bulkFavorite(action === 'favorite'); return; }
    }
    if (['favorite', 'unfavorite', 'export'].includes(action)) bulkConfirm = { kind: action, count };
  }

  // Every bulk action asks first: Delete through the bridge, Move inside its sheet once a collection is chosen.
  const BULK_CONFIRM = {
    favorite: { title: 'bulk.favoriteConfirm', label: 'bulk.favorite' },
    unfavorite: { title: 'bulk.unfavoriteConfirm', label: 'bulk.unfavorite' },
    export: { title: 'bulk.exportConfirm', label: 'bulk.export' },
  };

  function bulkAnswer(yes) {
    const ask = bulkConfirm;
    if (!yes || !ask) { bulkConfirm = null; return; }
    bulkConfirm = null;
    if (ask.kind === 'favorite') bulkFavorite(true);
    else if (ask.kind === 'unfavorite') bulkFavorite(false);
    else if (ask.kind === 'export') push({ kind: 'export', ids: checkedItems.map((item) => item.ref.id) });
  }

  // Esc leaves select mode; Ctrl+A ticks every row (outside text fields, from the list or the page).
  function selectKeys(event) {
    if (event.ctrlKey && !event.altKey && (event.key === 'a' || event.key === 'A') && !inTextField(event.target)
        && (selecting || event.target?.closest?.('[role="listbox"]')) && list?.items?.length) {
      event.preventDefault(); selectAll(); return true;
    }
    if (selecting && event.key === 'Escape' && !event.ctrlKey && !event.altKey && !(event.target === searchInput && query)) {
      event.preventDefault(); exitSelect(); return true;
    }
    return false;
  }

  async function trash(ref) {
    if (selecting && checked.size) { bulkAction('delete'); return; }
    const result = await call('item_trash', ref);
    if (okOrToast(result, t('home.notTrashed'))) notice(result);
  }

  async function copyField(ref, field) {
    if (ref.source !== 'credential') return;
    const result = await call('item_copy', ref, field);
    if (okOrToast(result, t('home.notCopied'))) notice(result);
  }
  const copyPassword = (ref) => copyField(ref, 'password');

  function inTextField(target) {
    const tag = target?.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable;
  }

  // Arrows, Enter and Ctrl+C reach the item list from anywhere on the main screen, including the search box
  // (arrows and Enter only there, so typing and copying text in it keep working).
  function listKeys(event) {
    if (!itemList || event.target?.closest?.('[role="listbox"]')) return false; // the list handles its own keys
    const inSearch = event.target === searchInput;
    if (inTextField(event.target) && !inSearch) return false;
    if (event.altKey || event.metaKey) return false;
    const arrow = event.key === 'ArrowDown' || event.key === 'ArrowUp';
    const copy = event.ctrlKey && (event.key === 'c' || event.key === 'C');
    if (inSearch && !(arrow || event.key === 'Enter')) return false;
    if (!arrow && event.key !== 'Enter' && !copy) return false;
    if (event.key === 'Enter' && inSearch && list?.items?.length) selected = list.items[0].ref; // Enter in search opens the top hit
    else if (event.key === 'Enter' && !selected && list?.items?.length) selected = list.items[0].ref;
    return itemList.key(event);
  }

  // Esc goes back one page; Ctrl+[ and Ctrl+] go back and forward through the pages.
  function pageKeys(event) {
    if (sheet || update || offer || menu || quick || document.querySelector('.scrim')) return false;
    const top = pages[pages.length - 1];
    if (top && OVERLAYS.has(top.kind)) return false; // the dialog handles its own keys
    if (event.key === 'Escape' && !event.ctrlKey && !event.altKey && panePage) {
      if (event.defaultPrevented) return true;
      event.preventDefault(); pop(); return true;
    }
    if (event.ctrlKey && !event.altKey && event.key === '[' && panePage) { event.preventDefault(); pop(); return true; }
    if (event.ctrlKey && !event.altKey && event.key === ']' && forward.length) { event.preventDefault(); goForward(); return true; }
    return false;
  }

  async function keys(event) {
    // Esc in a non-empty search box clears it first.
    if (event.key === 'Escape' && event.target === searchInput && query && !event.ctrlKey && !event.altKey) {
      event.preventDefault(); query = ''; refresh(); return;
    }
    if (pageKeys(event)) return;
    // F1 / ? open the shortcuts from the main screen only, never over a sheet, page or dialog.
    if ((event.key === 'F1' || (event.key === '?' && !inTextField(event.target))) && !event.ctrlKey && !event.altKey
        && !sheet && !pages.length && !update && !offer && !document.querySelector('.scrim')) {
      event.preventDefault();
      route('shortcuts');
      return;
    }
    if (sheet && sheet.kind !== 'editor' && sheet.kind !== 'typed') return;
    // An open editor may hold unsaved changes: only the lock shortcuts reach past it (its own Esc asks first).
    if (sheet && !(event.ctrlKey && (event.key === 'l' || event.key === 'L'))) return;
    if (!sheet && !pages.length && !update && !offer && !menu && !document.querySelector('.scrim') && selectKeys(event)) return;
    if (!sheet && !pages.length && !update && !offer && !document.querySelector('.scrim') && listKeys(event)) return;
    if (event.ctrlKey && (event.key === 'k' || event.key === 'K')) { event.preventDefault(); replaceSheet({ kind: 'palette' }); }
    else if (event.ctrlKey && (event.key === 'n' || event.key === 'N')) { event.preventDefault(); replaceSheet({ kind: 'new' }); }
    else if (event.ctrlKey && event.altKey && (event.key === 'l' || event.key === 'L')) { event.preventDefault(); okOrToast(await call('lock_emergency'), t('home.lockFailed')); }
    else if (event.ctrlKey && (event.key === 'l' || event.key === 'L')) { event.preventDefault(); okOrToast(await call('vault_lock'), t('home.lockFailed')); }
    else if (event.ctrlKey && (event.key === 'f' || event.key === 'F')) { event.preventDefault(); searchInput?.focus(); }
  }
</script>

<svelte:window onkeydown={keys} />

{#snippet itemSheets()}
{#if sheet?.kind === 'editor'}
  {#key sheet}
    <LoginEditor bind:this={editor} ref={sheet.ref} draft={sheet.draft ?? null} newPassword={!!sheet.newPassword} onclose={(saved) => { sheet = null; if (saved) { selected = saved; refresh(); } }}
      onbinding={(entryId) => { sheet = null; push({ kind: 'desktop', entryId }); }} />
  {/key}
  {:else if sheet?.kind === 'typed'}
  {#key sheet}
    <TypedEditor bind:this={editor} kind={sheet.itemKind} ref={sheet.ref} onclose={(saved) => { sheet = null; if (saved) { selected = saved; refresh(); } }} />
  {/key}
  {:else if sheet?.kind === 'generator'}
    <Generator onclose={() => (sheet = null)} />
  {/if}
{/snippet}

{#snippet pageView(pg)}
    {#if pg.kind === 'security'}
      <SecurityPage onclose={pop} onroute={route} active={pg === panePage} />
    {:else if pg.kind === 'health'}
      <HealthPage filter={pg.filter} scanAll={pg.scanAll} onclose={pop} onroute={route}
        onopen={(id, kind = 'web') => { closePages(); openItem(kind === 'web' ? { source: 'credential', id, kind }
          : { source: 'typed', id, kind }); }}
        onchangepassword={async (id) => {
          if (!(await replaceSheet(null))) return;
          const page = await call('change_password_open', id);
          if (page.ok && page.note) toast(page.note);
          sheet = { kind: 'editor', ref: { source: 'credential', id, kind: 'web' }, newPassword: true };
        }} />
    {:else if pg.kind === 'unlocking'}
      <UnlockingPage startHello={!!pg.startHello} onclose={pop} />
    {:else if pg.kind === 'recovery'}
      <RecoveryPage initial={pg.initial} onclose={pop} />
    {:else if pg.kind === 'settings'}
      <SettingsPage section={pg.section} onclose={pop} onroute={route} />
    {:else if pg.kind === 'licence'}
      <LicencePage onclose={pop} />
    {:else if pg.kind === 'connections'}
      <ConnectionsPage onclose={pop} />
    {:else if pg.kind === 'passkey-doctor'}
      <PasskeyDoctorPage onclose={pop} />
    {:else if pg.kind === 'hygiene'}
      <HygienePage onclose={() => { pop(); refresh(); }} onopen={(ref) => { closePages(); refresh(); selected = ref; }} />
    {:else if pg.kind === 'privacy-proof'}
      <PrivacyProofPage onclose={pop} />
    {:else if pg.kind === 'developer'}
      <DeveloperPage onclose={pop} />
    {:else if pg.kind === 'profiles'}
      <ProfilesPage onclose={pop} />
    {:else if pg.kind === 'desktop'}
      <DesktopSheet token={pg.token ?? null} entryId={pg.entryId ?? null} onclose={() => { pop(); refresh(); }} />
    {:else if pg.kind === 'workspace'}
      <WorkspacePages kind={pg.which} onclose={pop} />
    {:else if pg.kind === 'onboarding'}
      <OnboardingPage onclose={pop} onroute={route} />
    {:else if pg.kind === 'import'}
      <ImportSheet onclose={() => { pop(); refresh(); }} />
    {:else if pg.kind === 'export'}
      <ExportSheet ids={pg.ids ?? null} onclose={pop} />
    {:else if pg.kind === 'transfer'}
      <TransferSheet onclose={() => { pop(); refresh(); }} />
    {:else if pg.kind === 'share'}
      <ShareSheet item={pg.item} onclose={pop} />
    {:else if pg.kind === 'incoming'}
      <IncomingSheet onclose={() => { pop(); refresh(); }} onchanged={refresh} />
    {:else if pg.kind === 'phone-backup'}
      <PhoneBackupSheet onclose={() => { pop(); refresh(); }} />
    {:else if pg.kind === 'sync'}
      <SyncPage onclose={pop} onlicence={() => push({ kind: 'licence' }, refresh)} onconnections={() => push({ kind: 'connections' })} />
    {:else if pg.kind === 'sync-status'}
      <SyncStatusPage onclose={pop} onsettings={() => push({ kind: 'sync' })} />
    {:else if pg.kind === 'trash'}
      <TrashPage onclose={() => { pop(); refresh(); }} />
    {:else if pg.kind === 'import-menu'}
      <ImportExportMenu page onclose={pop} onpick={(target) => route(target)} />
    {:else if pg.kind === 'scan'}
      <ScanSheet onclose={pop} ondone={refresh}
        onedit={async (draft, ref) => {
          pop();
          if (!(await replaceSheet({ kind: 'editor', ref, draft }))) call('login_close', draft.draft_id);
        }} />
    {/if}
{/snippet}

<div class="home">
  <aside class="side"><Sidebar {nav} active={panePage ? PAGE_OPEN : filter} activeActions={activeActions}
    onfilter={sidebarFilter} onaction={sidebarAction} />
    <SyncPill onopen={() => { replacing = true; push({ kind: 'sync-status' }); replacing = false; }} /></aside>
  <section class="center" hidden={!!panePage}>
    <TopBar bind:query bind:searchInput oninput={searched} onlock={() => call('vault_lock')}
      onnew={() => replaceSheet({ kind: 'new' })} onpalette={() => replaceSheet({ kind: 'palette' })} />
    {#if !filter && !query && !chip}<Overview {overview} collapsed={overviewCollapsed} ontoggle={toggleOverview}
      onreminders={() => { replacing = true; route('reminders'); replacing = false; }} />{/if}
    {#if !filter && !query && !chip && !overviewCollapsed}<CodesCard />{/if}
    {#if list?.import_card && !filter && !query && !chip}
      <section class="import-card" aria-label={t('home.importTitle')}>
        <h2>{t('home.importTitle')}</h2>
        <p>{t('home.importText')}</p>
        <div class="import-card-actions">
          <button type="button" class="primary" onclick={() => { replacing = true; push({ kind: 'import', action: 'import_clicked' }, refresh); replacing = false; }}>{t('home.import')}</button>
          <button type="button" onclick={dismissImportCard}>{t('common.notNow')}</button>
        </div>
      </section>
    {/if}
    <div class="list-head">
      <h1>{list?.context.title ?? t('home.allItems')}</h1>
      <span class="count">{list ? t('home.itemCount', { count: list.count, number: formatNumber(list.count) }) : ''}</span>
      <SortMenu sort={list?.sort ?? null} searching={!!query.trim()} onchange={setSort} />
      {#if !selecting && list?.items?.length}<button type="button" class="select-btn" onclick={startSelect}>{t('bulk.select')}</button>{/if}
    </div>
    {#if selecting}
      <BulkBar count={checkedItems.length} total={list?.items?.length ?? 0} onselectall={selectAll}
        ondeselectall={deselectAll} ondone={exitSelect} onaction={bulkAction} />
    {/if}
    <Chips counts={list?.chips ?? {}} active={chip} onselect={setChip}
      setup={setupCard && !filter && !query ? setupCard.progress : null} onsetup={openSetup} onsetuphide={hideSetupCard} />
    <ItemList bind:this={itemList} items={list?.items ?? []} {selected} empty={list?.empty}
      onselect={(ref) => (selected = ref)} onopen={openItem} onemptyaction={emptyAction}
      onmenu={openMenu} ontrash={trash} oncopy={copyPassword} oncopyfield={copyField}
      {selecting} {checked} oncheck={check} waitingLine={list?.waiting_line ?? ''} onwaiting={() => route('licence')} />
  </section>
  <section class="right" hidden={!!panePage}>
    <DetailPane {selected} icon={list?.items?.find((i) => i.ref.id === selected?.id)?.icon ?? null}
      iconChoice={list?.items?.find((i) => i.ref.id === selected?.id)?.icon_choice ?? null} onedit={openItem} onchanged={refresh}
      onshare={shareItem} onmanagecollections={() => route('collections', {}, refresh)}
      onexport={(ref) => push({ kind: 'export', ids: [ref.id] }, refresh)} />
    {#if reminder}<Modal title={reminder.title} message={reminder.text} allowLabel={t('home.checkNow')} denyLabel={t('common.notNow')} onanswer={reminderAnswer} />{/if}
    {#if storeMove}<Modal title={storeMove.title} message={storeMove.text} allowLabel={t('storeMove.open')} denyLabel={t('storeMove.later')} onanswer={storeMoveAnswer} />{/if}
    {#if ratePrompt}<Modal title={ratePrompt.title} message={ratePrompt.text} allowLabel={t('home.rateNow')} denyLabel={t('home.noThanks')} onanswer={rateAnswer} />{/if}
    {#if quick}<QuickAccess onclose={() => (quick = false)} onopen={(ref) => { quick = false; openItem(ref); }} />{/if}
    {#if !panePage}{@render itemSheets()}{/if}
  </section>
  {#if panePage}
    <section class="pane" aria-label={t('home.page')}>
      {#each panePages as pg (pg.id)}
        <div class="page-slot" hidden={pg !== panePage}>{@render pageView(pg)}</div>
      {/each}
      {@render itemSheets()}
    </section>
  {/if}
  <div class="status-row">
    <PhraseReminder stamp={pages.length} onroute={(target, params) => { replacing = true; route(target, params); replacing = false; }} />
    <BackupBanner onroute={(target, params) => { replacing = true; route(target, params); replacing = false; }} />
    <StatusLine {status} />
  </div>
</div>

{#if sheet?.kind === 'palette'}
  <Palette onclose={() => (sheet = null)} onopen={(ref) => { selected = ref; }} onnavigate={navigate} />
{:else if sheet?.kind === 'new'}
  <NewItem onclose={() => (sheet = null)} onchoose={chooseNewKind} />
{/if}
{#each pages as pg (pg.id)}
  {#if pg.kind === 'master'}
    <div class="dialog-host"><MasterSheet onclose={pop} /></div>
  {:else if pg.kind === 'backup-password'}
    <div class="dialog-host"><BackupPasswordSheet mode={pg.mode} onclose={pop} /></div>
  {:else if pg.kind === 'totp-lock'}
    <div class="dialog-host"><TotpLockSheet collectionId={pg.collectionId} collectionName={pg.collectionName} initial={pg.initial} onclose={pop} /></div>
  {/if}
{/each}
{#if update}
  <Modal title={t('home.updateTitle')} message={updateText} allowLabel={t('home.openRelease')} denyLabel={t('common.close')} onanswer={openRelease} />
{/if}
{#if offer}
  <Modal title={offer.title} message={offer.text} allowLabel={t('home.setUp')} denyLabel={t('common.notNow')} onanswer={answerOffer} />
{/if}
{#if bulkConfirm}
  {@const ask = BULK_CONFIRM[bulkConfirm.kind]}
  <Modal title={t(ask.title, { count: bulkConfirm.count, number: formatNumber(bulkConfirm.count) })}
    message={ask.text ? t(ask.text) : ''} allowLabel={t(ask.label)} denyLabel={t('common.cancel')} danger={!!ask.danger}
    onanswer={bulkAnswer} />
{/if}
{#if bulkMove}
  <BulkCollectionsSheet refs={bulkMove} onclose={() => (bulkMove = null)} ondone={refresh} />
{/if}
{#if menu}
  <ItemMenu item={menu.item} at={menu.at} cli={menu.cli} onpick={menuPick} onclose={() => (menu = null)} />
{/if}
{#if collectionsFor}
  <ItemCollectionsSheet selected={collectionsFor} onclose={() => (collectionsFor = null)} onsaved={() => refresh()}
    onmanage={() => route('collections', {}, refresh)} />
{/if}

<style>
  .home {
    height: 100%;
    display: grid;
    /* Fits the 900 px minimum window less its frame (about 884 px of page): 210 + 320 + 300 + gaps and padding. */
    grid-template-columns: 210px minmax(320px, 1fr) minmax(300px, 0.9fr);
    grid-template-rows: 1fr auto;
    gap: 10px;
    padding: 10px 10px 0;
  }
  .side, .center, .right, .pane {
    min-height: 0; display: flex; flex-direction: column; position: relative;
    background: var(--wash-base); border-radius: 14px; border: 1px solid var(--separator);
  }
  .side { background: transparent; border-color: transparent; }
  .import-card {
    margin: 4px 16px 8px; padding: 12px 14px; border-radius: 12px;
    border: 1px solid var(--separator); background: var(--wash-raised, var(--wash-base));
  }
  .import-card h2 { margin: 0 0 4px; font: 600 15px var(--font-display); }
  .import-card p { margin: 0 0 10px; color: var(--text-faint); font-size: 13px; }
  .import-card-actions { display: flex; gap: 8px; }
  .import-card-actions button {
    height: 30px; padding: 0 14px; border-radius: 999px; cursor: pointer; font: inherit; font-size: 13px;
    border: 1px solid var(--glass-border); background: var(--glass); color: var(--text);
  }
  .import-card-actions button:hover { background: var(--glass-hover); }
  .import-card-actions button.primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); font-weight: 600; }
  .import-card-actions button.primary:hover { background: var(--accent-hover); }
  .list-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 10px; padding: 4px 16px 6px; min-width: 0; }
  h1 { margin: 0; font: 600 20px var(--font-display); }
  .count { color: var(--text-faint); font-size: 12.5px; }
  .select-btn { margin-left: auto; align-self: center; background: none; border: none; color: var(--link); cursor: pointer; font: inherit; font-size: 13px; padding: 2px 4px; }
  .center :global(.list) { flex: 1; }
  .status-row { grid-column: 1 / -1; }
  .pane { grid-column: 2 / -1; grid-row: 1; }
  .page-slot { position: absolute; inset: 0; }
  .page-slot[hidden], .center[hidden], .right[hidden] { display: none; }
  /* True dialogs (password prompts) are the only pages shown over the whole window. */
  .dialog-host { position: fixed; inset: 0; z-index: 40; background: var(--scrim); }
  @media (max-width: 720px) {
    .home { grid-template-columns: 56px minmax(280px, 1fr) minmax(300px, 0.9fr); }
  }
</style>
