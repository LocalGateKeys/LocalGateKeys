// Import conflicts (spec 2026-11-21): wording helpers for the "Which password is current?" panel.
// Pure functions so they can be tested without the bridge; `t` and `formatDate` are passed in.

/** "A", "A and B", "A, B and C". */
export function joinSources(sources, t) {
  const list = (sources ?? []).filter(Boolean);
  if (list.length <= 1) return list[0] ?? '';
  if (list.length === 2) return t('importConflicts.join2', { a: list[0], b: list[1] });
  return t('importConflicts.joinMany', { list: list.slice(0, -1).join(', '), last: list[list.length - 1] });
}

/** "{sources} · changed {date}" or "{sources} · no date in export"; `date` is Unix seconds. */
export function optionLine(option, t, formatDate) {
  const sources = joinSources(option.sources, t);
  if (!option.date) return t('importConflicts.lineUndated', { sources });
  return t('importConflicts.lineDated', { sources, date: formatDate(new Date(option.date * 1000), { dateStyle: 'medium' }) });
}

/** The site shown for a group: its host name, else the origin as given. */
export function siteName(group) {
  try { return new URL(group.origin).hostname; } catch { return group.origin ?? ''; }
}

/** One letter for the site tile when there is no logo. */
export function siteInitial(group) {
  const name = siteName(group).replace(/^www\./, '');
  return (name[0] ?? '?').toUpperCase();
}

/** The group to show after `currentId` is decided: the next undecided one, else the same one. */
export function nextGroup(groups, currentId) {
  const list = groups ?? [];
  const at = list.findIndex((g) => g.id === currentId);
  const after = [...list.slice(at + 1), ...list.slice(0, Math.max(at, 0))];
  return (after.find((g) => !g.decided) ?? list[at] ?? list[0] ?? null)?.id ?? null;
}
