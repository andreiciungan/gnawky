import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { c, clear, ask, confirm, pause, select, checklist, sevTag, printLogo, wordmark, ticker, fmtDuration } from './ui.js';
import {
  loadConfig, saveConfig, configExists, ensureOutDir, OUT_DIR, DEFAULT_CONFIG,
} from './config.js';
import { detectProject, semgrepRulesFor } from './detect.js';
import { TOOLS, tool, toolVersion, installCommand, installTool } from './tools.js';
import {
  performScan, loadLastScan, writeReports, reportFile, htmlReportFile, filterFindings, visibleFindings,
} from './scan.js';
import { SEVERITY_ORDER, loadIgnores, addIgnores, removeIgnore } from './finding.js';
import {
  loadTriage, runTriage, triageItems, batchCount, triageOrder, secretDenyRules, VERDICTS, URGENCIES,
  findingSource, TRIAGE_SOURCES, MAX_PARALLEL, triageEstimate, falsePositivesLast, isLikelyFalsePositive,
} from './triage.js';
import {
  AUDIT_TOOL, PLUGIN_DIR, latestAudit, auditCounts, nextAuditRun, recordAuditRun, buildAuditTask, scanAudit,
} from './audit.js';
import {
  isAutoFixable, emptyPlan, planSize, addFixToPlan, describePlan, preflight, applyPlan, hasDependencyChanges,
  DIRTY_PROBLEM, planMismatch, uncommittedFiles, stashChanges, gnawkyStash, restoreStash, upgradeNowInPlace, npmErrorHeadline,
  planSteps, regressions, undoFix, isForced,
} from './fix.js';
import { isAvailable, IS_WIN, scanDependencies } from './scanners.js';
import { usesNext } from './nextjs.js';
import { saveFixRecord, advisoryIds } from './fixlog.js';
import {
  groupFindings, isGroup, groupFixes, groupTitle, groupTriage, severityCounts, advisoryTitle, idsOf, alsoFixes, triageByPackage,
} from './groups.js';
import { rcFile, isInstalled as isHookInstalled, install, uninstall, refresh as refreshHook } from './shellhook.js';
import { hookTarget, isHookInstalled as isCommitHookOn, installHook, uninstallHook, lefthookSnippet, husky4Snippet } from './githook.js';
import { recommendPin, pinSpec } from './overrides.js';
import {
  PROFILES, SCOPE_MODES, projectFiles, buildTree, itemsOf, stateOf, toggle, selectedCount, validKeys, shortKey, scopeSummary,
} from './scope.js';
import {
  packageManager, detectPackageManager, foreignAuditFindings, lockfileName, runLabel, auditName, isDepAudit, DEP_AUDIT_TOOLS,
} from './pm.js';
import {
  scopeText, groupScopeText, shipsToProd, isProdFirst, prodFirstCount, priorityTier,
} from './prod.js';
import {
  startScripts, guessUrl, validUrl, parsePaths, urlAnswers, waitForUrl, startServer, reportPath, readResult, buildSmokeTask,
  saveFixBranch, fixBranchFor, clearFixBranch, reportFromFixBranch,
} from './smoke.js';
import {
  detectScripts, runScript, runScripts, describeResult, packagesWithInstallScripts, diffFindings, rebuild, hasNodeModules,
} from './verify.js';

// ------------------------------------------------------------------ helpers

const loc = (f) => (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '');
const fmtDate = (iso) => new Date(iso).toLocaleString();

function safeIgnores(dir) {
  try { return loadIgnores(dir); } catch { return []; }
}

function readPkg(dir) {
  try { return JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')); } catch { return null; }
}

function summary(findings) {
  if (!findings.length) return c.green('no findings');
  const colors = { critical: c.red, high: c.red, medium: c.yellow, low: c.blue, info: c.gray };
  return SEVERITY_ORDER
    .map((s) => [s, findings.filter((f) => f.severity === s).length])
    .filter(([, n]) => n)
    .map(([s, n]) => colors[s](`${n} ${s}`))
    .join(', ');
}

// HEADER_LINES: what header() prints under the logo (name, status, rule, blank line).
const HEADER_LINES = 4;

/** `below`: lines the screen prints after the header, so the big logo is only shown when it all fits. */
function header(s, { logo = false, below } = {}) {
  clear();
  const name = s.pkg?.name ?? path.basename(s.dir);
  if (logo) {
    printLogo(below === undefined ? undefined : { below: HEADER_LINES + below });
    console.log(`${c.bold(name)}  ${c.gray(s.dir)}`);
  } else {
    console.log(`${wordmark()}  ${c.bold(name)}  ${c.gray(s.dir)}`);
  }
  const bits = [s.result ? `Last scan ${fmtDate(s.result.date)}${fromWorkspaceScan(s) ? c.gray(' (workspace, dependencies only)') : ''}: ${summary(s.result.findings)}` : c.gray('Not scanned yet')];
  const first = s.result ? prodFirstCount(s.result.findings) : 0;
  if (first) bits.push(c.bold(c.red(`${first} to fix for production first`)));
  const fb = fixBranchHere(s);
  if (fb) bits.push(c.yellow(`on fix branch ${fb.branch}${fb.smoke ? ` (smoke test: ${fb.smoke.result})` : ', not smoke-tested'}`));
  if (s.cfg.offline) bits.push(c.yellow('offline mode'));
  if (s.result && foreignAuditFindings(s.result.findings, s.pm).length) {
    bits.push(c.bold(c.yellow(`these results come from ${foreignAuditFindings(s.result.findings, s.pm)[0].tool.replace('-', ' ')}, but this project uses ${s.pm === 'yarn' ? 'yarn' : 'npm'}: scan again before fixing`)));
  } else if (s.stale && s.result) bits.push(c.yellow('results may be out of date, rescan'));
  if (!s.pkg) bits.push(c.yellow('no package.json here'));
  console.log(bits.join(c.gray('  ·  ')));
  console.log(c.gray('─'.repeat(Math.min(process.stdout.columns || 60, 72))));
  console.log();
}

function triageTag(t) {
  if (!t) return '';
  if (t.verdict === 'false-positive') return c.green('[likely false positive]');
  const u = { now: (x) => c.bold(c.red(x)), soon: c.yellow, low: c.gray }[t.urgency] ?? c.gray;
  return u(`[${URGENCIES[t.urgency]}${t.verdict === 'needs-review' ? ', unsure' : ''}]`);
}

function printFinding(f, t) {
  console.log(`${sevTag(f.severity)} ${c.bold(f.title)}\n`);
  const row = (k, v) => v && console.log(`  ${c.gray(k.padEnd(14))}${v}`);
  row('Location', loc(f));
  row('Production', scopeLine(f.scope ? [f] : []));
  row('Found by', `${f.tool} (${f.ruleId})`);
  row('CWE', f.cwe?.join(', '));
  row('Details', f.description);
  row('Suggested fix', f.fix.detail);
  row('More info', f.url);
  row('ID', c.gray(f.fingerprint));
  if (f.audit) {
    row('Audit', `verified by the full audit${f.audit.confidence ? `, ${f.audit.confidence} confidence` : ''}${f.audit.likelihood ? ` (likelihood ${f.audit.likelihood}, impact ${f.audit.impact})` : ''}`);
    row('Attacker', f.audit.attacker);
    if (f.audit.conditions.length) row('Conditions', f.audit.conditions.join('; '));
    if (f.audit.trace.length) row('Trace', f.audit.trace.map((x) => `${x.kind} ${x.file}:${x.line}`).join(' → '));
    row('Full report', c.gray(f.audit.runDir));
  }
  if (t) row("Claude's take", `${triageTag(t)} ${VERDICTS[t.verdict]}. ${t.reason} ${c.gray('(a suggestion; check it)')}`);
  console.log();
}

/** "ships to production (via axios)", in red when it's critical/high, gray when dev only. */
function scopeLine(findings) {
  const text = groupScopeText(findings);
  if (!text) return null;
  if (findings.some(isProdFirst)) return `${c.red(text)}  ${c.bold(c.red('fix first'))}`;
  return findings.some(shipsToProd) ? text : c.gray(text);
}

/** A tag for lists: nothing for production findings, [dev only] for the rest. */
const devTag = (findings) => (findings.some((f) => f.scope) && !findings.some(shipsToProd) ? c.gray('[dev only]') : '');

/** A group of advisories for one package: the shared fix once, then one line per advisory. */
function printGroup(g, triage, { max = 12 } = {}) {
  if (!isGroup(g)) return printFinding(g.lead, triage.entries[g.lead.fingerprint]);
  const n = g.findings.length;
  console.log(`${sevTag(g.severity)} ${c.bold(groupTitle(g))}  ${c.gray(`(${severityCounts(g.findings)})`)}\n`);
  const row = (k, v) => v && console.log(`  ${c.gray(k.padEnd(14))}${v}`);
  row('Package', g.package);
  row('Production', scopeLine(g.findings));
  row('Also covers', alsoFixes(g) && `${alsoFixes(g)}: installed by ${g.package}; npm expects this upgrade to fix them (not checked)`);
  const fixes = groupFixes(g);
  if (fixes.length === 1) {
    row('Suggested fix', `${fixes[0].fix.detail} ${c.gray(`(covers all ${n})`)}`);
  } else {
    console.log(`  ${c.gray('Suggested fix')}`);
    for (const x of fixes) {
      const tag = x.auto ? c.green(`automatic, ${x.findings.length}`) : c.yellow(`manual, ${x.findings.length}`);
      console.log(`    • ${x.fix.detail} ${c.gray('(')}${tag}${c.gray(')')}`);
    }
  }
  const takes = triageByPackage(g, triage);
  if (takes.length === 1) {
    const { t } = takes[0];
    row("Claude's take", `${triageTag(t)} ${VERDICTS[t.verdict]}. ${t.reason} ${c.gray('(a suggestion; check it)')}`);
  } else if (takes.length > 1) {
    console.log(`  ${c.gray("Claude's take")} ${c.gray('(suggestions; check them)')}`);
    for (const { package: p, t } of takes) {
      const verdict = t.verdict === 'false-positive' ? '' : ` ${VERDICTS[t.verdict]}.`;
      console.log(`    • ${c.bold(p)}: ${triageTag(t)}${verdict} ${t.reason}`);
    }
  }
  console.log(`\n  ${c.bold('Advisories')}`);
  for (const f of g.findings.slice(0, max)) {
    const ids = idsOf(f);
    const manual = fixes.length > 1 && !isAutoFixable(f) ? c.yellow(' (manual)') : '';
    console.log(`    ${sevTag(f.severity)} ${advisoryTitle(f)}${manual}${ids.length ? `  ${c.gray(ids.join(', '))}` : ''}`);
  }
  if (n > max) console.log(c.gray(`    … and ${n - max} more (see Browse findings or the report)`));
  console.log();
}

/** Label for the fix option of a group: how many of its findings it fixes. */
function fixLabel(g, base) {
  const auto = g.findings.filter(isAutoFixable).length;
  if (!isGroup(g) || !auto) return base;
  return `${base} (${auto === g.findings.length ? `all ${auto}` : `${auto} of ${g.findings.length}, the rest need a manual fix`})`;
}

function dropFromResult(s, fingerprints) {
  const set = new Set(fingerprints);
  const before = s.result.findings.length;
  s.result.findings = s.result.findings.filter((f) => !set.has(f.fingerprint));
  s.result.ignoredCount += before - s.result.findings.length;
  writeReports(s.dir, s.result);
}

// ------------------------------------------------------------------ screens

async function scanScreen(s) {
  header(s);
  console.log(`${c.bold('Scanning')} ${c.gray('(read-only: nothing in your project is changed)')}\n`);
  s.result = await performScan(s.dir, s.cfg, (m) => console.log(c.gray(m)), { onStep: (label) => ticker(label) });
  s.browse = null;
  s.stale = false;

  console.log();
  for (const t of s.result.tools) {
    const icon = t.status === 'ran' ? c.green('✔') : t.status === 'skipped' ? c.yellow('–') : c.red('✖');
    const msg = t.status === 'ran' ? `${t.count} finding(s)${t.note ? c.gray(`  ·  ${t.note}`) : ''}` : c.gray(t.message);
    const time = t.seconds >= 1 ? c.gray(`  ·  ${fmtDuration(t.seconds)}`) : '';
    console.log(`  ${icon} ${t.name.padEnd(12)} ${msg}${time}`);
  }
  if (s.result.tools.every((t) => t.status !== 'ran')) {
    console.log(c.yellow('\n  ⚠ No scanner ran, so "no findings" does NOT mean the project is safe.'));
    console.log(c.yellow('    Open "Tools & scanners" from the menu to see what is missing.'));
  }
  console.log(`\n  ${c.bold('Result:')} ${summary(s.result.findings)}\n`);

  const n = s.result.findings.length;
  const next = await select('Next step', [
    { label: 'Review & fix findings one by one', value: 'review', disabled: !n },
    { label: 'Browse findings', value: 'view', disabled: !n },
    { label: 'Back to menu', value: null },
  ]);
  if (next) await SCREENS[next](s);
}

async function viewScreen(s) {
  // Where the user was (page and finding), kept on `s` so it survives opening a
  // finding and leaving the screen; a new scan starts again at the top.
  s.browse ??= { page: 0, key: null };
  for (;;) {
    header(s);
    const list = groupFindings(s.result.findings);
    if (!list.length) {
      console.log(c.green('No findings to show.'));
      await pause();
      return;
    }
    const size = 9;
    const pages = Math.ceil(list.length / size);
    const at = list.findIndex((g) => g.key === s.browse.key);
    // Back from a finding that is still listed: its page. Otherwise (e.g. it was ignored) the same page number.
    const page = Math.min(at >= 0 && s.browse.fromDetail ? Math.floor(at / size) : s.browse.page, pages - 1);
    const items = list.slice(page * size, (page + 1) * size);

    const options = items.map((g, i) => ({
      label: isGroup(g)
        ? `${sevTag(g.severity)} ${groupTitle(g)}  ${c.gray(`(${severityCounts(g.findings)})`)}  ${devTag(g.findings)} ${triageTag(groupTriage(g, s.triage))}`.replace(/  +/g, '  ')
        : `${sevTag(g.severity)} ${g.lead.title}  ${devTag([g.lead])} ${triageTag(s.triage.entries[g.lead.fingerprint])} ${c.gray(loc(g.lead))}`.replace(/  +/g, '  '),
      value: g,
      number: page * size + i + 1,
    }));
    options.push({ static: '' });
    if (pages > 1) {
      const prev = page > 0 ? c.accent('← Previous page') : c.gray('← Previous page');
      const next = page < pages - 1 ? c.accent('Next page →') : c.gray('Next page →');
      options.push({ static: `${prev}    ${c.gray('·')}    ${next}` });
    }
    options.push({ label: 'Back', value: null });

    const first = page * size + 1;
    const what = list.length === s.result.findings.length ? 'Findings' : 'Items';
    const grouped = what === 'Items' ? c.gray(`, ${s.result.findings.length} findings (advisories grouped by the package their fix changes)`) : '';
    const title = pages > 1
      ? `${what} ${first}-${first + items.length - 1} of ${list.length}${grouped}  ${c.gray(`(page ${page + 1} of ${pages})`)}. Choose one for details`
      : `${what} (${list.length})${grouped}. Choose one for details`;
    const cursor = items.findIndex((g) => g.key === s.browse.key);
    const pick = await select(title, options, {
      initial: cursor >= 0 ? cursor : null,
      keys: pages > 1 ? { right: 'next', left: 'prev' } : {},
      hint: pages > 1 ? '←/→ page' : '',
    });

    s.browse.fromDetail = false;
    if (pick === 'next' || pick === 'prev') {
      s.browse = { page: Math.min(Math.max(0, page + (pick === 'next' ? 1 : -1)), pages - 1), key: null };
      continue;
    }
    s.browse.page = page;
    if (!pick) return;
    s.browse = { page, key: pick.key, fromDetail: true };
    if (isGroup(pick)) await groupScreen(s, pick.key);
    else await detailScreen(s, pick.lead);
  }
}

/** One package's advisories: act on all of them at once, or open one. */
async function groupScreen(s, key) {
  for (;;) {
    const g = groupFindings(s.result.findings).find((x) => x.key === key);
    if (!g) return;
    if (!isGroup(g)) return detailScreen(s, g.lead);
    header(s);
    printGroup(g, s.triage);
    const auto = g.findings.filter(isAutoFixable);
    const action = await select('What do you want to do?', [
      { label: auto.length ? fixLabel(g, 'Fix automatically') : 'Fix automatically (not available, see suggested fix)', value: 'fix', disabled: !auto.length },
      { label: `Ask Claude to explain these ${g.findings.length} advisories and propose a fix`, value: 'claude' },
      { label: `Ignore all ${g.findings.length} (needs a reason)`, value: 'ignore' },
      { label: 'Open one advisory', value: 'one' },
      { label: 'Back', value: null },
    ]);
    if (!action) return;
    if (action === 'fix') {
      const plan = emptyPlan();
      for (const f of auto) addFixToPlan(plan, f);
      return confirmAndApply(s, plan);
    }
    if (action === 'claude') return claudeScreen(s, null, g);
    if (action === 'ignore') {
      const reason = await ask('Why are these safe to ignore? (leave empty to cancel) ');
      if (!reason) continue;
      addIgnores(s.dir, g.findings.map((finding) => ({ finding, reason })));
      dropFromResult(s, g.findings.map((f) => f.fingerprint));
      console.log(c.green(`✔ Ignored ${g.findings.length} advisories. You can restore them from "Ignored findings".`));
      console.log(c.gray('  New advisories for this package will still show up.'));
      await pause();
      return;
    }
    if (action === 'one') {
      header(s);
      const pick = await select(`${g.package}: choose an advisory`, [
        ...g.findings.map((f) => ({ label: `${sevTag(f.severity)} ${advisoryTitle(f)}  ${c.gray(idsOf(f).join(', '))}`, value: f })),
        { label: 'Back', value: null },
      ]);
      if (pick) await detailScreen(s, pick);
    }
  }
}

async function detailScreen(s, f) {
  header(s);
  printFinding(f, s.triage.entries[f.fingerprint]);
  const auto = isAutoFixable(f);
  const action = await select('What do you want to do?', [
    { label: auto ? 'Fix it automatically' : 'Fix automatically (not available, see suggested fix)', value: 'fix', disabled: !auto },
    { label: 'Ask Claude to explain it and propose a fix', value: 'claude' },
    { label: 'Ignore it (needs a reason)', value: 'ignore' },
    { label: 'Back', value: null },
  ]);
  if (action === 'fix') {
    const plan = emptyPlan();
    addFixToPlan(plan, f);
    await confirmAndApply(s, plan);
  } else if (action === 'ignore') {
    const reason = await ask('Why is this safe to ignore? (leave empty to cancel) ');
    if (!reason) return;
    addIgnores(s.dir, [{ finding: f, reason }]);
    dropFromResult(s, [f.fingerprint]);
    console.log(c.green('✔ Ignored. You can restore it from "Ignored findings".'));
    await pause();
  } else if (action === 'claude') {
    await claudeScreen(s, f);
  }
}

/**
 * Before Review & fix: when Claude hasn't triaged any finding yet, offer a triage first (once per
 * session; "don't ask again" is saved per project). Returns 'review' to review in Claude's order,
 * 'plain' for the usual order, or null when the user backs out.
 */
async function offerTriage(s) {
  if (s.triageOffered || s.cfg.askTriage === false || s.cfg.offline || IS_WIN || !isAvailable('claude')) return 'plain';
  const all = triageable(s);
  const fresh = all.filter((f) => !s.triage.entries[f.fingerprint]);
  if (!fresh.length) return 'plain';
  // Triaged before: ask only about new findings that the last triage's filter would have covered
  // (e.g. a new critical advisory after a rescan), not about the ones left out on purpose.
  const f0 = s.cfg.triageFilter;
  const partly = fresh.length < all.length;
  const todo = partly
    ? (f0 ? fresh.filter((f) => f0.severities.includes(f.severity) && f0.sources.includes(findingSource(f)) && (f0.scopes ?? SCOPE_ROWS).includes(scopeKey(f))) : [])
    : fresh;
  if (!todo.length) return 'plain';
  s.triageOffered = true;
  header(s);
  console.log(c.bold(partly
    ? `Claude hasn't triaged ${todo.length} new finding(s) that match your last triage (${f0.severities.join(', ')}).\n`
    : `Claude hasn't triaged these ${all.length} finding(s) yet.\n`));
  console.log('  A triage has Claude read your code and say, for each finding, whether it\'s a real issue');
  console.log('  here and how urgent it is. Likely false positives then move to the end of Review & fix,');
  console.log('  so you fix what matters first. You see what it checks, the cost and the privacy notes first.\n');
  const pick = await select('Run a Claude triage before Review & fix?', [
    { label: 'Yes, triage first', value: 'triage' },
    { label: 'No, review now', value: 'plain' },
    { label: 'No, and don\'t ask again for this project', value: 'never' },
  ]);
  if (pick === null) return null;
  if (pick === 'never') {
    s.cfg.askTriage = false;
    saveConfig(s.dir, s.cfg);
    return 'plain';
  }
  if (pick === 'plain') return 'plain';
  const next = await triageScreen(s, { fromReview: true });
  // Backed out of the triage before it ran: review as usual.
  return next ?? 'plain';
}

async function reviewScreen(s, { claudeOrder = false } = {}) {
  // New findings without a verdict can come up in either order (e.g. after a rescan).
  const next = await offerTriage(s);
  if (next === null) return;
  if (next === 'review') claudeOrder = true;
  const plan = emptyPlan();
  // Likely false positives (Claude triage) go last in both orders: real issues come first.
  const list = falsePositivesLast(groupFindings(claudeOrder ? triageOrder(s.result.findings, s.triage) : [...s.result.findings]), s.triage);
  for (const [i, g] of list.entries()) {
    header(s);
    const what = list.length === s.result.findings.length ? 'Finding' : 'Item';
    const tier = Math.min(...g.findings.map(priorityTier));
    const fp = g.findings.every((f) => isLikelyFalsePositive(f, s.triage));
    const stage = fp ? 'likely false positive (Claude triage)' : ['fix for production first', 'ships to production', 'dev only'][tier];
    console.log(c.gray(`${what} ${i + 1} of ${list.length}   ·   ${stage}   ·   planned so far: ${describePlan(plan).length} change(s)\n`));
    printGroup(g, s.triage);
    const auto = g.findings.filter(isAutoFixable);
    const all = isGroup(g) ? ` all ${g.findings.length}` : '';
    const choice = await select('Your decision', [
      { label: fixLabel(g, 'Fix automatically'), value: 'fix', disabled: !auto.length },
      { label: 'Skip for now', value: 'skip' },
      { label: `Ignore${all} (needs a reason)`, value: 'ignore' },
      { label: 'Stop reviewing', value: 'stop' },
    ]);
    if (choice === null || choice === 'stop') break;
    if (choice === 'fix') for (const f of auto) addFixToPlan(plan, f);
    if (choice === 'ignore') {
      const reason = await ask('Why is this safe to ignore? (leave empty to skip) ');
      if (reason) for (const f of g.findings) plan.ignores.push({ finding: f, reason });
    }
  }
  if (!planSize(plan)) {
    header(s);
    console.log('No changes selected. Nothing was changed.');
    await pause();
    return;
  }
  await confirmAndApply(s, plan);
}

/**
 * For each package whose version will be forced ("resolutions"/"overrides"), asks whether to
 * write a ^range or an exact version, with Gnawky's recommendation first. False if the user backs out.
 */
async function choosePins(s, plan) {
  const field = s.pm === 'yarn' ? 'resolutions' : 'overrides';
  for (const step of planSteps(plan).filter((st) => isForced(st.kind))) {
    const { pin, reason } = recommendPin(s.dir, step.package);
    header(s);
    const caret = pinSpec(step.version, 'caret');
    const exact = pinSpec(step.version, 'exact').padEnd(caret.length);
    console.log(c.bold(`Force ${step.package} to ${step.version} with ${field === 'overrides' ? 'an' : 'a'} "${field}" entry in package.json\n`));
    console.log(`  ${c.bold(caret)}  ${c.gray(`allows later ${step.version.split('.')[0]}.x releases, so future fixes arrive with your next install.`)}`);
    console.log(`  ${c.bold(exact)}  ${c.gray('stays on this version until you change it. Pick this if a newer release is broken.')}`);
    console.log(`\n  ${c.green('Recommended:')} ${pinSpec(step.version, pin)}, because ${reason}\n`);
    const options = [
      { label: `${pinSpec(step.version, 'caret')}  (range)`, value: 'caret' },
      { label: `${pinSpec(step.version, 'exact')}  (exact)`, value: 'exact' },
    ].map((o) => (o.value === pin ? { ...o, label: `${o.label}  (Recommended)` } : o))
      .sort((a, b) => (b.value === pin) - (a.value === pin));
    const choice = await select(`How should ${step.package} be pinned?`, options);
    if (choice === null) return false;
    plan.pins[step.package] = choice;
  }
  return true;
}

async function confirmAndApply(s, plan) {
  if (!(await choosePins(s, plan))) return;
  header(s);
  console.log(c.bold('Here is what will happen:\n'));
  for (const line of describePlan(plan)) console.log(`  • ${line}`);
  const deps = hasDependencyChanges(plan);
  let problem = deps ? (planMismatch(s.dir, plan) ?? preflight(s.dir)) : null;
  if (problem === DIRTY_PROBLEM) {
    const stashed = await stashScreen(s, plan);
    if (stashed === null) return;
    if (stashed) problem = preflight(s.dir);
  }
  if (deps) {
    console.log(problem
      ? c.yellow(`\n  ⚠ Dependency fixes will be skipped: ${problem}`)
      : c.gray('\n  Dependency changes are made on a new git branch, with install scripts disabled.'));
    const d = detectPackageManager(s.dir);
    if (!problem && d.why) {
      console.log(c.gray(`  Uses ${d.pm === 'npm' ? 'npm' : 'yarn'}, because ${d.why} (also found: ${d.others.join(', ')}).`));
    }
  }
  console.log();
  if (deps && problem && !plan.ignores.length) {
    console.log('Nothing else is in this plan, so nothing was changed.');
    await pause();
    return;
  }
  let opts = { scripts: [], oneAtATime: false };
  if (deps && !problem) {
    opts = await chooseVerification(s, plan);
    if (!opts) return;
  }
  if (!(await confirm('Apply this plan?'))) {
    console.log('Cancelled. Nothing was changed.');
    await pause();
    return;
  }
  console.log();
  // Run the scripts on the current code first: if they already fail, offer to fix them before
  // any dependency change, since Gnawky can't tell otherwise whether the fix breaks them.
  if (opts.scripts.length && hasNodeModules(s.dir)) {
    const baseline = await baselineScreen(s, opts.scripts);
    if (!baseline) return;
    opts = { ...opts, baseline };
  }
  const report = await applyPlan(s.dir, plan, (m) => console.log(m), { ...opts, onBreak: (info) => breakScreen(s, info) });
  if (plan.ignores.length) dropFromResult(s, plan.ignores.map((i) => i.finding.fingerprint));
  if (report.branch) return verifyScreen(s, report);
  await pause();
}

/**
 * Uncommitted changes block a dependency fix (it needs a clean branch). Offers to stash them and
 * give them back afterwards. Returns true (stashed), false (go on without the dependency fixes)
 * or null (cancel).
 */
async function stashScreen(s, plan) {
  const files = uncommittedFiles(s.dir);
  const base = gitOut(s.dir, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout.trim();
  console.log(c.yellow(`\n  ⚠ You have uncommitted changes on ${base}:`));
  for (const l of files.slice(0, 8)) console.log(c.gray(`      ${l}`));
  if (files.length > 8) console.log(c.gray(`      … and ${files.length - 8} more`));
  console.log(c.gray('    The fix goes on a new branch from a clean state, so your changes don\'t end up in it.\n'));
  const onlyDeps = !plan.ignores.length;
  const choice = await select('What now?', [
    { label: `Stash them and continue (Gnawky gives them back when you're on ${base} again)`, value: 'stash' },
    ...(onlyDeps ? [] : [{ label: 'Continue without the dependency fixes (only save the ignores)', value: 'skip' }]),
    { label: 'Cancel (commit or stash them yourself first)', value: null },
  ]);
  if (choice === null) return null;
  if (choice === 'skip') return false;
  const r = stashChanges(s.dir);
  if (!r.ok) {
    console.log(c.red(`\n✖ git stash failed: ${r.error}`));
    await pause();
    return null;
  }
  console.log(c.green(`\n  ✔ Stashed your changes ("gnawky: before fix on ${base}" in git stash list).`));
  return true;
}

/** Gives back the changes stashed before a fix, when on their branch again. */
async function restoreStashScreen(s) {
  const st = gnawkyStash(s.dir);
  if (!st) return;
  header(s);
  const r = restoreStash(s.dir, st);
  if (r.ok) console.log(c.green(`✔ Your changes from before the fix are back on ${st.branch}.`));
  else {
    console.log(c.red(`✖ git stash pop failed:\n${r.error}`));
    console.log(c.gray(`\nThe stash is kept. Resolve it with git (git stash list, git stash pop ${st.ref}).`));
  }
  await pause();
}

const gitOut = (dir, args) => spawnSync('git', args, { cwd: dir, encoding: 'utf8' });

/** Changed files outside .gnawky/, from git status. */
function changedFiles(dir) {
  return gitOut(dir, ['status', '--porcelain']).stdout.split('\n')
    .filter((l) => l.trim() && !l.slice(3).startsWith(`${OUT_DIR}/`) && l.slice(3) !== '.gnawky-ignore.json');
}

/**
 * Runs the verify scripts on the current code, before any change. When some already fail, the
 * user can have Claude fix them first, re-run them, or go on anyway. Returns the results to
 * reuse as the fix's "before" run, or null to stop (nothing changed).
 */
async function baselineScreen(s, scripts) {
  for (;;) {
    const branch = gitOut(s.dir, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout.trim();
    console.log(c.bold(`Before the fix (on ${branch}, nothing changed yet):`));
    const results = runScripts(s.dir, scripts, 'before', (m) => console.log(m));
    const failed = scripts.filter((n) => !results[n].ok);
    if (!failed.length) return results;

    for (;;) {
      header(s);
      console.log(c.bold(c.yellow(`${failed.map((n) => runLabel(s.pm, n)).join(', ')} already fail${failed.length === 1 ? 's' : ''} before any change.\n`)));
      console.log('If you go on, Gnawky can\'t tell whether the fix breaks them. Fixing them first, in a');
      console.log(`separate commit on ${branch}, keeps the security fix clean and checkable.\n`);
      for (const n of failed) {
        console.log(c.gray(`${runLabel(s.pm, n)}, last lines (full log: ${path.relative(s.dir, results[n].logFile)}):`));
        console.log(c.gray(results[n].tail.split('\n').slice(-8).join('\n')) + '\n');
      }
      const choice = await select('What now?', [
        { label: 'Fix them first with Claude (no dependency is changed yet)', value: 'claude', disabled: s.cfg.offline },
        { label: 'Run them again (after fixing them yourself)', value: 'rerun' },
        { label: `Go on with the fix anyway (only ${scripts.filter((n) => results[n].ok).map((n) => runLabel(s.pm, n)).join(', ') || 'the dependency checks'} will tell if it breaks something)`, value: 'go' },
        { label: 'Cancel (nothing was changed)', value: null },
      ]);
      if (choice === null) return null;
      if (choice === 'go') return results;
      if (choice === 'rerun') {
        header(s);
        break;
      }
      // claude
      const before = new Set(changedFiles(s.dir));
      await launchClaude(s, buildTestFixPrompt(s, failed, results, branch));
      const changed = changedFiles(s.dir).filter((l) => !before.has(l));
      header(s);
      if (changed.length) {
        console.log(c.bold('Claude changed these files:\n'));
        for (const l of changed.slice(0, 20)) console.log(`  ${l}`);
        if (changed.length > 20) console.log(c.gray(`  … and ${changed.length - 20} more`));
        console.log(c.gray('\n  The dependency fix needs a clean working tree, so these must be committed first.\n'));
        const next = await select('Commit them?', [
          { label: `Commit them on ${branch} ("Fix failing ${failed.join(', ')} before dependency upgrades")`, value: 'commit' },
          { label: 'Not now: I\'ll review and commit them myself, then start the fix again', value: null },
        ]);
        if (!next) return null;
        const files = changed.map((l) => l.slice(3).replace(/^.* -> /, ''));
        const add = gitOut(s.dir, ['add', '-A', '--', ...files]);
        const commit = add.status === 0 && gitOut(s.dir, ['commit', '-m', `Fix failing ${failed.join(', ')} before dependency upgrades`]);
        if (!commit || commit.status !== 0) {
          console.log(c.red(`\n✖ git commit failed:\n${((commit || add).stderr || '').trim()}`));
          await pause();
          return null;
        }
        console.log(c.green(`\n✔ Committed on ${branch}.\n`));
      }
      break; // run the scripts again
    }
  }
}

/**
 * One at a time: a change broke scripts that passed before it. Fix the code with Claude (then the
 * scripts run again), run them again after a manual fix, undo the change, or keep it anyway.
 */
async function breakScreen(s, { step, broken, results, fixedAfter }) {
  const runs = broken.map((n) => runLabel(s.pm, n)).join(', ');
  for (;;) {
    header(s);
    console.log(c.bold(c.yellow(`${step.label} ${fixedAfter ? 'still breaks' : 'breaks'} ${runs}.\n`)));
    console.log(`${broken.length === 1 ? 'It' : 'They'} passed before this change. Often the new version only needs a small change`);
    console.log('in your code, tests or config (a renamed option, a new default…).\n');
    for (const n of broken) {
      console.log(c.gray(`${runLabel(s.pm, n)}, last lines (full log: ${path.relative(s.dir, results[n].logFile)}):`));
      console.log(c.gray(results[n].tail.split('\n').slice(-8).join('\n')) + '\n');
    }
    const choice = await select('What now?', [
      { label: 'Fix it with Claude: adapt the code to the new version, then run the scripts again', value: 'claude', disabled: s.cfg.offline },
      { label: 'Run them again (after changing the code yourself)', value: 'retry' },
      { label: 'Undo this change and go on with the next one', value: 'revert' },
      { label: `Keep it anyway (${runs} stay${broken.length === 1 ? 's' : ''} broken, fix it later)`, value: 'keep' },
    ]);
    if (choice === null || choice === 'revert') return 'revert';
    if (choice === 'retry' || choice === 'keep') {
      if (choice === 'retry') header(s);
      return choice;
    }
    if (await launchClaude(s, buildBreakPrompt(s, step, broken, results))) {
      header(s);
      console.log(c.bold(`Running ${runs} again…`));
      return 'retry';
    }
  }
}

function buildBreakPrompt(s, step, broken, results) {
  const logs = broken.map((n) => `- \`${runLabel(s.pm, n)}\`: \`${path.relative(s.dir, results[n].logFile)}\``).join('\n');
  return `# Adapt the code to a dependency upgrade (started by Gnawky)

Gnawky is upgrading dependencies one at a time to fix security vulnerabilities, on the current git branch. This change:
- ${step.label}

made these package.json scripts fail. They passed right before it:
${logs}

Find out why: read the logs, find what changed in the upgraded package (renamed or removed APIs, new defaults, config format, peer dependencies), and the code, tests or config in this project that it affects. Then fix the project so the scripts pass with the new version. Prefer the smallest change. If it can't reasonably be fixed in the project (for example the new version drops something the project needs), say so and recommend undoing this upgrade instead; don't force it.

Rules. Follow them strictly:
- Show me each change and wait for my approval before writing it.
- You may run the failing scripts to check your fix (${broken.map((n) => `\`${runLabel(s.pm, n)}\``).join(', ')}).
- Don't change package.json dependencies or the lockfile, and don't run installs, \`npm audit fix\`, install scripts (\`npm rebuild\`), \`git commit\` or \`git push\`.
- Don't open .env files, private keys or credentials, and never print secret values.
- When done, tell me in a few lines what you changed, and that I can exit (/exit) to go back to Gnawky, which runs the scripts again and keeps the upgrade if they pass.
`;
}

function buildTestFixPrompt(s, failed, results, branch) {
  const logs = failed.map((n) => `- \`${runLabel(s.pm, n)}\`: \`${path.relative(s.dir, results[n].logFile)}\``).join('\n');
  return `# Fix scripts that already fail, before a dependency upgrade (started by Gnawky)

Gnawky is about to upgrade dependencies to fix security vulnerabilities. It runs these package.json scripts before and after the upgrade to see whether the upgrade breaks anything, but they already fail now, on \`${branch}\`, before any change:
${logs}

Find out why each one fails (read the log, then the code and config it points at) and fix it, so the scripts pass on the current dependencies. Don't upgrade, add or remove dependencies: that's the next step, and it has to stay separate. If a failure can't be fixed in the code (it needs a service, a secret or a network that isn't there), say so and suggest how to run the script without it.

Rules. Follow them strictly:
- Show me each change and wait for my approval before writing it.
- You may run the failing scripts to check your fix (${failed.map((n) => `\`${runLabel(s.pm, n)}\``).join(', ')}).
- Don't change package.json dependencies or the lockfile, and don't run installs, \`npm audit fix\`, \`git commit\` or \`git push\`. Gnawky offers to commit when you're done.
- Don't open .env files, private keys or credentials, and never print secret values.
- When done, tell me in a few lines what you changed, and that I can exit (/exit) to go back to Gnawky, which runs the scripts again.
`;
}

/** Asks which package.json scripts should verify the fix. Returns null if the user backs out. */
async function chooseVerification(s, plan) {
  const available = detectScripts(s.dir);
  if (!available.length) {
    console.log(c.yellow('  ⚠ No test, build, lint or typecheck script in package.json.'));
    console.log(c.gray('    Gnawky will check dependency compatibility, but can\'t check that your project still runs.\n'));
    return { scripts: [], oneAtATime: false };
  }
  const cmds = (names) => names.map((n) => runLabel(s.pm, n)).join(', ');
  console.log(c.bold('Check that your project still works?'));
  console.log(c.gray('  Gnawky can run your package.json scripts before and after the fix, so it can tell'));
  console.log(c.gray('  whether the fix broke something or it was already failing.'));
  console.log(`  ${c.yellow('This runs your project\'s own code')} ${c.gray('(tests may start servers or use the network).')}`);
  console.log(c.gray('  Each script gets 15 minutes. Install scripts stay disabled.\n'));
  const choices = [{ label: `Yes, run: ${cmds(available)}`, value: available }];
  if (available.includes('test') && available.length > 1) choices.push({ label: `Only: ${runLabel(s.pm, 'test')}`, value: ['test'] });
  choices.push({ label: 'No, only check dependency compatibility', value: [] });
  const scripts = await select('Verify the fix?', choices);
  if (scripts === null) return null;

  let oneAtATime = false;
  if (scripts.length && planSteps(plan).length > 1) {
    console.log();
    const mode = await select('How should the fixes be applied?', [
      { label: 'One package at a time: run the scripts after each, and ask what to do if one breaks them (slower)', value: 'one' },
      { label: 'All at once, then run the scripts (faster)', value: 'all' },
    ]);
    if (mode === null) return null;
    oneAtATime = mode === 'one';
  }
  console.log();
  return { scripts, oneAtATime };
}

function printVerifyReport(pm, report, audit) {
  const runs = (n) => runLabel(pm, n);
  const tree = pm === 'yarn' ? 'yarn check' : 'npm ls';
  const ok = (m) => console.log(`  ${c.green('✔')} ${m}`);
  const warn = (m) => console.log(`  ${c.yellow('⚠')} ${m}`);
  const bad = (m) => console.log(`  ${c.red('✖')} ${m}`);
  const sub = (m) => console.log(`      ${c.gray(m)}`);

  console.log(`${c.bold('Fix results')}  ${c.gray(`on branch ${report.branch}`)}\n`);
  console.log(c.bold('Changes'));
  for (const st of report.steps) {
    const label = `${st.label}${st.major ? c.yellow('  (major)') : ''}`;
    if (st.status === 'applied' && st.keptBroken) warn(`${label}  ${c.yellow(`kept, but it breaks ${st.broke.map(runs).join(', ')}`)}`);
    else if (st.status === 'applied') ok(`${label}  ${c.gray(`${st.findings} finding(s)${st.note ? `  ·  ${st.note}` : ''}`)}`);
    else if (st.status === 'skipped') ok(`${label}  ${c.gray(st.note)}`);
    else if (st.status === 'reverted') warn(`${label}  ${c.yellow(`undone: it broke ${st.broke.map(runs).join(', ')}`)}`);
    else {
      bad(`${label}  ${c.red(`${pm === 'yarn' ? 'yarn' : 'npm'} failed, not applied`)}`);
      const why = npmErrorHeadline(st.error);
      if (why) sub(why.length > 110 ? `${why.slice(0, 107)}…` : why);
    }
  }

  console.log(`\n${c.bold('Compatibility')}`);
  if (report.lsNew.length) {
    bad(`${report.lsNew.length} new dependency problem(s) found by ${tree}:`);
    for (const p of report.lsNew.slice(0, 8)) sub(p);
  } else {
    ok(`No new dependency problems (${tree})${report.lsPreexisting ? c.gray(`  ·  ${report.lsPreexisting} that already existed`) : ''}`);
  }
  if (report.engines.length) {
    warn(`Packages that say they don't support your Node ${process.version}:`);
    for (const e of report.engines.slice(0, 8)) sub(e);
  } else {
    ok(`Installed packages support your Node ${process.version}`);
  }

  if (audit) {
    console.log(`\n${c.bold(auditName(pm))}`);
    const line = `fixed ${audit.fixed.length}  ·  still open ${audit.remaining.length}`;
    if (!audit.fixed.length && audit.remaining.length && !audit.added.length) {
      warn(`${line}  ${c.gray('· nothing was fixed')}`);
    } else if (audit.added.length) {
      warn(`${line}  ·  ${c.yellow(`new ${audit.added.length}`)}`);
      for (const f of audit.added.slice(0, 5)) console.log(`      ${sevTag(f.severity)} ${f.title}`);
      sub('New ones usually come from the upgraded packages\' own dependencies. Rescan and review them.');
    } else {
      ok(line);
    }
  }

  console.log(`\n${c.bold('Your scripts')}`);
  if (report.scriptsSkipped) {
    warn(`Not run: ${report.scriptsSkipped}`);
  } else if (!report.scripts.length) {
    warn('Not run, so this fix is not verified. Run your app and tests before you commit.');
  } else {
    for (const n of report.scripts) {
      const before = report.baseline[n];
      const after = report.after[n];
      if (report.oneAtATime) {
        if (after && !after.ok) bad(`${runs(n)}  ${c.red('FAILS after a change you kept')}`);
        else if (before.ok) ok(`${runs(n)}  ${c.gray('passed before, and after every change that was kept')}`);
        else warn(`${runs(n)}  ${c.gray('was already failing before the fix, so it could not judge the changes')}`);
      } else if (before.ok && after.ok) ok(`${runs(n)}  ${c.gray('passed before and after')}`);
      else if (before.ok) bad(`${runs(n)}  ${c.red(`passed before, ${after.timedOut ? 'TIMES OUT' : 'FAILS'} after the fix`)}`);
      else if (after.ok) ok(`${runs(n)}  ${c.gray('failed before, passes now')}`);
      else warn(`${runs(n)}  ${c.gray('failed before and after (not caused by the fix)')}`);
    }
  }

  const broken = regressions(report);
  const failedSteps = report.steps.filter((st) => st.status === 'failed');
  console.log();
  if (broken.length) console.log(c.bold(c.red(`✖ The fix broke: ${broken.map(runs).join(', ')}`)));
  else if (report.scripts.length && !report.lsNew.length) console.log(c.bold(c.green('✔ Everything that worked before still works.')));
  if (failedSteps.length) {
    console.log(c.bold(c.red(`✖ Not applied: ${failedSteps.map((st) => st.label).join(', ')}.`)));
    console.log(c.gray('  Its advisories are still open. See why below, or have Claude help with the upgrade.'));
  }
  console.log();
}

/** After a dependency fix: show the checks, then keep, undo, or dig into failures. */
async function verifyScreen(s, report) {
  saveFixBranch(s.dir, report);
  let audit = null;
  let auditAll = null;
  const runAudit = async () => {
    if (s.cfg.offline || s.cfg.scanners['npm-audit'] === false) return;
    console.log();
    const done = ticker(`running ${auditName(s.pm)} again`);
    const res = await scanDependencies(s.dir);
    done(res.findings ? `${auditName(s.pm)}: ${res.findings.length} finding(s)` : `${auditName(s.pm)} failed`, res.findings ? 'ok' : 'fail');
    if (res.findings) {
      auditAll = filterFindings(s.dir, s.cfg, res.findings);
      audit = diffFindings(s.result.findings.filter(isDepAudit), auditAll);
    }
  };
  await runAudit();

  for (;;) {
    header(s);
    printVerifyReport(s.pm, report, audit);
    const broken = regressions(report);
    const failed = report.scripts.filter((n) => report.after[n] && !report.after[n].ok);
    const native = broken.length ? packagesWithInstallScripts(s.dir) : [];
    const failedSteps = report.steps.filter((st) => st.status === 'failed');
    if (report.smoke) printSmokeResult(s, report.smoke);
    const choice = await select('What now?', [
      { label: 'Keep the changes on this branch', value: 'keep' },
      { label: `Undo everything (back to ${report.base}, delete the branch)`, value: 'undo' },
      { label: report.smoke ? 'Smoke test in the browser again' : 'Smoke test in the browser with Claude (optional)', value: 'smoke', disabled: s.cfg.offline },
      ...(failedSteps.length ? [
        { label: `Fix the failed upgrade with Claude (${failedSteps.map((st) => st.package ?? st.label).join(', ')}; then Gnawky checks again)`, value: 'claudeUpgrade', disabled: s.cfg.offline },
        { label: `Show why ${failedSteps.length === 1 ? 'it' : 'they'} failed (${s.pm === 'yarn' ? 'yarn' : 'npm'} output)`, value: 'stepOutput' },
      ] : []),
      ...(failed.length ? [{ label: 'Show the output of the failed scripts', value: 'output' }] : []),
      ...(broken.length && native.length
        ? [{ label: `Run npm rebuild, then retry (runs install scripts of ${native.length} package(s))`, value: 'rebuild' }] : []),
      ...(broken.length ? [{ label: 'Fix it with Claude (then Gnawky runs the failing scripts again)', value: 'claude', disabled: s.cfg.offline }] : []),
    ]);

    if (choice === 'undo') {
      // Code changes (e.g. Claude's) aren't part of the dependency fix: Undo leaves them alone.
      const other = changedFiles(s.dir).map((l) => l.slice(3)).filter((f) => !/(^|\/)(package\.json|package-lock\.json|yarn\.lock|npm-shrinkwrap\.json)$/.test(f));
      if (other.length) {
        console.log(c.yellow(`\n  Other changed files stay as they are (uncommitted, they come along to ${report.base}):`));
        for (const f of other.slice(0, 10)) console.log(c.gray(`    ${f}`));
        if (other.length > 10) console.log(c.gray(`    … and ${other.length - 10} more`));
        console.log(c.gray('  To throw them away too: git checkout -- <file>  (or git stash)\n'));
      }
      if (!(await confirm(`Throw away all dependency changes on ${report.branch}?`))) continue;
      console.log();
      if (undoFix(s.dir, report, (m) => console.log(m))) {
        clearFixBranch(s.dir);
        const st = gnawkyStash(s.dir);
        if (st) {
          const r = restoreStash(s.dir, st);
          console.log(r.ok ? `✔ Your changes from before the fix are back on ${st.branch}.`
            : c.red(`✖ Could not give back your stashed changes (${r.error.split('\n')[0]}). They're still in git stash list.`));
        }
      }
      s.stale = false;
      await pause();
      return;
    }
    if (choice === 'stepOutput') {
      header(s);
      for (const st of failedSteps) {
        console.log(c.bold(st.label) + c.gray(`  ${st.command ? `($ ${st.command})` : ''}`));
        console.log(st.error + '\n');
        if (st.logFile) console.log(c.gray(`Full output: ${path.relative(s.dir, st.logFile)}\n`));
      }
      await pause();
      continue;
    }
    if (choice === 'claudeUpgrade') {
      if (!(await launchClaude(s, buildUpgradeHelpPrompt(s, report, failedSteps)))) continue;
      header(s);
      // What Claude (or you) changed: is the upgrade in place now?
      for (const st of failedSteps) {
        if (upgradeNowInPlace(s.dir, st)) {
          Object.assign(st, { status: 'applied', note: 'applied with Claude' });
          console.log(c.green(`✔ ${st.label}: in place now.`));
        } else {
          console.log(c.yellow(`⚠ ${st.label}: still not in place.`));
        }
      }
      if (report.scripts.length) {
        console.log(c.bold('\nRunning your scripts again…'));
        report.after = runScripts(s.dir, report.scripts, 'after-claude', (m) => console.log(m));
        // From here on, compare every script before / after, as with "all at once".
        report.oneAtATime = false;
        for (const st of report.steps) if (st.keptBroken) st.keptBroken = false;
      }
      await runAudit();
      report.diffStat = gitOut(s.dir, ['diff', '--stat']).stdout.trim();
      saveFixBranch(s.dir, report);
      await pause();
      continue;
    }
    if (choice === 'output') {
      header(s);
      for (const n of failed) {
        console.log(c.bold(runLabel(s.pm, n)) + c.gray(`  (last lines; full log: ${path.relative(s.dir, report.after[n].logFile)})`));
        console.log(report.after[n].tail + '\n');
      }
      await pause();
      continue;
    }
    if (choice === 'rebuild') {
      console.log(c.yellow('\nnpm rebuild runs the install scripts of every installed package (for example native builds).'));
      console.log(c.gray(`Packages with install scripts: ${native.slice(0, 10).join(', ')}${native.length > 10 ? ', …' : ''}`));
      if (!(await confirm('Only continue if you trust your dependencies. Run npm rebuild?'))) continue;
      console.log(c.gray('\n  running npm rebuild…'));
      const r = rebuild(s.dir);
      if (r.status !== 0) console.log(c.red(`  ✖ npm rebuild failed:\n${r.stderr.trim().split('\n').slice(-8).join('\n')}`));
      for (const n of broken) {
        console.log(c.gray(`  running ${runLabel(s.pm, n)}…`));
        report.after[n] = runScript(s.dir, n, 'after-rebuild');
        console.log(`    ${describeResult(report.after[n])}`);
      }
      await pause();
      continue;
    }
    if (choice === 'claude') {
      if (await launchClaude(s, buildVerifyPrompt(s, report, broken))) {
        header(s);
        console.log(c.bold('Running the failing scripts again…'));
        for (const n of broken) {
          console.log(c.gray(`  running ${runLabel(s.pm, n)}…`));
          report.after[n] = runScript(s.dir, n, 'after-claude');
          console.log(`    ${describeResult(report.after[n])}`);
        }
        // One at a time: a script that passes again no longer counts against the change kept.
        for (const st of report.steps) {
          if (!st.keptBroken) continue;
          st.broke = st.broke.filter((n) => !report.after[n]?.ok);
          if (!st.broke.length) Object.assign(st, { keptBroken: false, note: 'the scripts it broke were fixed in the code' });
        }
        await pause();
      }
      continue;
    }
    if (choice === 'smoke') {
      await smokeScreen(s, report);
      continue;
    }

    // Keep (also when the user just backs out).
    const saved = await saveFixLog(s, report, audit);
    if (auditAll) {
      const others = s.result.findings.filter((f) => !isDepAudit(f));
      s.result.findings = visibleFindings([...others, ...auditAll], s.cfg);
      const tool = s.result.tools.find((t) => DEP_AUDIT_TOOLS.includes(t.name));
      if (tool) tool.count = auditAll.length;
      writeReports(s.dir, s.result);
    } else {
      s.stale = true;
    }
    header(s);
    console.log(`${c.bold('Kept on branch')} ${report.branch}\n`);
    if (report.diffStat) console.log(`${report.diffStat}\n`);
    if (saved) printFixLog(s, saved);
    console.log('Next steps:');
    console.log('  1. Review the changes:  git diff');
    console.log('  2. If a package needs a build step:  npm rebuild');
    const files = `package.json ${lockfileName(s.pm)}`;
    // Code adapted to the upgrade (by Claude or by hand) belongs in the same commit.
    const code = changedFiles(s.dir).map((l) => l.slice(3)).filter((f) => !/(^|\/)(package\.json|package-lock\.json|yarn\.lock|npm-shrinkwrap\.json)$/.test(f));
    if (code.length) console.log(`  ${c.gray(`Also changed: ${code.slice(0, 6).join(', ')}${code.length > 6 ? ', …' : ''}`)}`);
    console.log(`  3. Commit on this branch:  git add ${files}${code.length ? ` ${code.slice(0, 6).join(' ')}${code.length > 6 ? ' …' : ''}` : ''} && git commit -m "Fix vulnerable dependencies"`);
    console.log(c.gray(`  To throw it all away:  git checkout -- ${files} && git checkout ${report.base} && git branch -D ${report.branch}`));
    if (gnawkyStash(s.dir, report.base)) {
      console.log(c.yellow(`\n  Your own changes are stashed. Back on ${report.base}, Gnawky offers to restore them`));
      console.log(c.gray(`  (or: git checkout ${report.base} && git stash pop).`));
    }
    if (!report.smoke && !s.cfg.offline) console.log(c.gray(`\n  Smoke test it in the browser later: start Gnawky on ${report.branch} and pick it from the menu.`));
    await pause();
    return;
  }
}

// ------------------------------------------------------------------ browser smoke test

function printSmokeResult(s, r) {
  const color = { PASS: c.green, FAIL: c.red, PARTIAL: c.yellow }[r.result] ?? c.gray;
  console.log(`${c.bold('Browser smoke test:')} ${color(r.result)}${r.summary ? `  ${r.summary}` : ''}`);
  console.log(c.gray(`  Report: ${path.relative(s.dir, r.file)}\n`));
}

/** Asks for the app URL, how it starts and which pages to check; saved per project. False if cancelled. */
async function smokeSetup(s) {
  const old = s.cfg.smoke ?? {};
  header(s);
  console.log(c.bold('Browser smoke test: setup for this project\n'));
  console.log('Claude opens your app in Chrome after a fix and checks that the pages still work.');
  console.log(c.gray('Saved for this project; change it any time from the smoke test screen.\n'));
  let url;
  for (;;) {
    const def = old.url ?? guessUrl(s.dir);
    url = (await ask(`App URL ${c.gray(`[${def}]`)}: `)) || def;
    if (validUrl(url)) break;
    console.log(c.yellow('Enter a full http:// or https:// URL, for example http://localhost:3000/'));
  }
  const scripts = startScripts(s.dir);
  console.log();
  const start = await select('Who starts the app for the test?', [
    ...scripts.map((n) => ({ label: `Gnawky runs "${runLabel(s.pm, n)}", and stops it after the test`, value: `script:${n}` })),
    { label: 'I start it myself (Gnawky waits until the URL answers)', value: 'self' },
  ], { initial: old.start === 'self' ? scripts.length : Math.max(0, scripts.indexOf(old.script)) });
  if (!start) return false;
  console.log();
  const defPaths = (old.paths ?? ['/']).join(', ');
  const paths = parsePaths((await ask(`Pages to check (paths, comma-separated) ${c.gray(`[${defPaths}]`)}: `)) || defPaths);
  s.cfg.smoke = start === 'self' ? { url, start: 'self', paths } : { url, start: 'script', script: start.slice(7), paths };
  saveConfig(s.dir, s.cfg);
  return true;
}

/** Starts the app if needed, hands the browser test to Claude, then shows its result. */
async function smokeScreen(s, report) {
  if (!isAvailable('claude')) {
    header(s);
    console.log(`Claude Code is not installed. Install it with: ${c.accent('npm install -g @anthropic-ai/claude-code')}`);
    return pause();
  }
  if (!s.cfg.smoke && !(await smokeSetup(s))) return;
  for (;;) {
    const cfg = s.cfg.smoke;
    header(s);
    console.log(c.bold('Browser smoke test with Claude\n'));
    console.log(`  App URL     ${cfg.url}`);
    console.log(`  Started by  ${cfg.start === 'self' ? 'you' : `Gnawky (${runLabel(s.pm, cfg.script)})`}`);
    console.log(`  Pages       ${cfg.paths.join(', ')}`);
    const changes = report.steps.filter((st) => st.status === 'applied').map((st) => st.label);
    console.log(`  Changes     ${changes.length ? changes.slice(0, 4).join(', ') + (changes.length > 4 ? `, +${changes.length - 4} more` : '') : c.gray('none found in package.json; Claude will check git diff')}`);
    if (report.guessed) console.log(c.gray(`              (read from package.json against ${report.base}; Gnawky didn't make this branch, or made it before it remembered fix branches)`));
    console.log(c.gray('\n  Needs Chrome with the Claude in Chrome extension. Claude opens a new tab, checks each'));
    console.log(c.gray('  page, writes a report, and you exit Claude (/exit) to come back here.\n'));
    const pick = await select('', [
      { label: 'Start the smoke test', value: 'go' },
      { label: 'Change these settings', value: 'setup' },
      { label: 'Back', value: null },
    ]);
    if (!pick) return;
    if (pick === 'setup') { await smokeSetup(s); continue; }
    break;
  }
  const cfg = s.cfg.smoke;
  let server = null;
  try {
    if (await urlAnswers(cfg.url)) {
      console.log(c.green(`\n  ✔ ${cfg.url} answers${cfg.start === 'script' ? ' already, so Gnawky uses it as it is' : ''}.`));
    } else if (cfg.start === 'script') {
      server = startServer(s.dir, s.pm, cfg.script);
      const done = ticker(`starting the app (${runLabel(s.pm, cfg.script)}) and waiting for ${cfg.url}`);
      const up = await waitForUrl(cfg.url, { isAlive: server.alive });
      done(up ? `${cfg.url} answers` : `${cfg.url} did not answer`, up ? 'ok' : 'fail');
      if (!up) {
        console.log(c.gray(`\n${server.tail()}\n`));
        console.log(c.gray(`Full log: ${path.relative(s.dir, server.logFile)}`));
        if (!(await confirm('Hand over to Claude anyway?'))) return;
      }
    } else {
      for (;;) {
        console.log(c.yellow(`\n  ${cfg.url} doesn't answer yet. Start your app (on this branch), then press Enter.`));
        await pause();
        if (await urlAnswers(cfg.url)) break;
        if (!(await confirm(`Still no answer from ${cfg.url}. Try again?`))) return;
      }
    }
    const file = reportPath(s.dir, report.branch);
    const smokeDir = fs.realpathSync(path.dirname(file));
    const changes = report.steps.filter((st) => st.status === 'applied').map((st) => st.label);
    const startedAt = Date.now();
    const launched = await launchClaude(s, buildSmokeTask({
      dir: s.dir, url: cfg.url, paths: cfg.paths, branch: report.branch, base: report.base, changes, report: file,
    }), {
      // Writes allowed only in .gnawky/smoke/ without asking; anything else asks first.
      args: ['--chrome', '--allowedTools', `Edit(/${smokeDir}/**)`, '--disallowedTools', 'NotebookEdit'],
      notice: [
        '  • This starts Claude Code with Claude in Chrome. Claude opens your app in a new Chrome tab',
        `    (${new URL(cfg.url).origin} only) and checks the pages you listed.`,
        '  • What Claude sees in the browser (page content, console and network messages) is sent to',
        '    Anthropic. Use a local or test environment, not production with real customer data.',
        '  • Claude is told not to log in, buy, or submit forms; if a page needs a login, it asks you.',
        `  • Claude writes its report to ${path.relative(s.dir, file)}; any other file change needs your approval.`,
        '  • When it\'s done, exit Claude (/exit) to come back to Gnawky.',
      ],
    });
    if (!launched) return;
    report.smoke = readResult(file, startedAt) ?? { result: 'UNKNOWN', summary: 'Claude did not write a report.', file };
    saveFixBranch(s.dir, report, report.smoke);
  } finally {
    if (server) {
      server.stop();
      console.log(c.gray('\n  Stopped the app Gnawky started.'));
    }
  }
}

/**
 * Saves which advisories the kept fix removed (with GHSA/CVE IDs) to .gnawky/fixes/.
 * Uses the re-audit when there is one; otherwise the findings the applied changes target.
 */
async function saveFixLog(s, report, audit) {
  const applied = report.steps.filter((st) => st.status === 'applied');
  if (!applied.length) return null;
  const targeted = new Set(applied.flatMap((st) => st.fingerprints ?? []));
  const fixed = audit ? audit.fixed : s.result.findings.filter((f) => targeted.has(f.fingerprint));
  const done = ticker('saving the fixed advisories');
  try {
    const saved = await saveFixRecord(s.dir, {
      report, fixed, verified: Boolean(audit), pm: s.pm, offline: s.cfg.offline,
      stillOpen: audit ? audit.remaining.length + audit.added.length : null,
    });
    done(`saved ${saved.record.fixed.length} fixed advisory(ies)`, 'ok');
    return saved;
  } catch (e) {
    done(`could not save the fixed advisories: ${e.message}`, 'fail');
    return null;
  }
}

function printFixLog(s, { json, md, record }) {
  const shown = record.fixed.slice(0, 10);
  console.log(c.bold(`Fixed advisories${record.verified ? '' : c.yellow('  (not confirmed by a new audit)')}`));
  for (const e of shown) console.log(`  ${sevTag(e.severity)} ${e.package}  ${c.gray(advisoryIds(e))}`);
  if (record.fixed.length > shown.length) console.log(c.gray(`  … and ${record.fixed.length - shown.length} more`));
  if (!record.fixed.length) console.log(c.gray('  none'));
  if (record.note) console.log(c.yellow(`  ⚠ ${record.note}`));
  console.log(c.gray(`  Saved to ${path.relative(s.dir, md)} (for a PR or ticket) and ${path.relative(s.dir, json)}\n`));
}

function buildClaudePrompt(s, f, g = null) {
  const secretFiles = [...new Set(s.result.findings.filter((x) => x.tool === 'gitleaks').map((x) => x.file))];
  const focus = g
    ? `Focus only on the ${g.findings.length} advisories for the package ${g.package} (fingerprints ${g.findings.map((x) => x.fingerprint).join(', ')}). They usually share one fix: treat them together, and say if any of them needs something different.`
    : f
      ? `Focus only on the finding with fingerprint ${f.fingerprint} ("${f.title}").`
      : 'Go through the findings, most severe first.';
  return `# Security fix session (started by Gnawky)

Read \`${OUT_DIR}/findings.json\`: it contains the results of a security scan of this project.
${focus}

For each finding: explain in plain language what an attacker could do, check in the code whether it is a real issue or a false positive, then give 1 to 3 fix options with trade-offs (effort, risk of breaking things) and say which one you recommend. Then ask me what I want to do.

Rules. Follow them strictly:
- Do not open .env files, private keys (*.pem, *.key), or any credentials file.${secretFiles.length ? `\n- Do not open these files, a scanner flagged them as containing secrets: ${secretFiles.join(', ')}. Work from the file name and line number only.` : ''}
- Never print secret values.
- For leaked secrets, tell me to rotate the credential first; removing it from the code is not enough.
- Do not change any file until I approve that specific change. Show me the diff first.
- Never run \`npm audit fix --force\`, install scripts, this project's code or tests, \`git commit\`, or \`git push\` unless I ask.
`;
}

function buildUpgradeHelpPrompt(s, report, steps) {
  const pmName = s.pm === 'yarn' ? 'yarn' : 'npm';
  const list = steps.map((st) => `- ${st.label}${st.command ? ` (\`${st.command}\`)` : ''}: ${st.findings} advisory(ies). Full output: \`${st.logFile ? path.relative(s.dir, st.logFile) : '(not saved)'}\``).join('\n');
  const applied = report.steps.filter((st) => st.status === 'applied').map((st) => `- ${st.label}`).join('\n') || '- (none)';
  return `# Help with a dependency upgrade that failed (started by Gnawky)

Gnawky is fixing security vulnerabilities on the git branch \`${report.branch}\` (started from \`${report.base}\`). These upgrades failed, so their advisories are still open:
${list}

Already applied on this branch:
${applied}

Goal: get each package above to at least the version shown (that's the version that fixes the advisories), with a dependency tree that installs cleanly.

1. Read the full output and say in plain words why ${pmName} refused (for example a peer dependency conflict: which package wants which version).
2. Look at package.json and the lockfile, and give 1 to 3 ways to do the upgrade with trade-offs, for example: upgrade related packages together (e.g. eslint-config-next or @next/* along with next, or react with react-dom), adjust an override/resolution, or (last resort, explain the risk) --legacy-peer-deps. Say which one you recommend and ask me.
3. After I agree, make the change and run the install, then check that it installed.

Rules. Follow them strictly:
- Ask before every change to package.json or the lockfile, and before every install command.
- Always install with \`--ignore-scripts\` (install scripts stay disabled).
- Never run \`npm audit fix --force\`, \`git commit\`, \`git push\` or \`git checkout\`/\`git reset\`.
- Don't open .env files, private keys or credentials, and never print secret values.
- When done, tell me in a few lines what you changed, and that I can exit (/exit) to go back to Gnawky, which checks the upgrade, runs the scripts and the audit again.
`;
}

function buildVerifyPrompt(s, report, broken) {
  const logs = broken.map((n) => `- \`${runLabel(s.pm, n)}\`: \`${path.relative(s.dir, report.after[n].logFile)}\``).join('\n');
  const changes = report.steps.filter((st) => st.status === 'applied').map((st) => `- ${st.label}`).join('\n');
  return `# Investigate a failing dependency upgrade (started by Gnawky)

Gnawky upgraded dependencies to fix security vulnerabilities, on the git branch \`${report.branch}\` (started from \`${report.base}\`). These scripts passed before the upgrade and fail after it.

Full output of each failing script:
${logs}

Changes made (see \`git diff package.json\`; \`resolutions\` (yarn) and \`overrides\` (npm) entries count as changes too):
${changes}

Find out why it fails: read the logs, identify which upgraded package causes it and what changed in it, and find the code in this project that is affected. Then give 1 to 3 ways to fix it with trade-offs (for example: adapt the code, pick a different version, or undo just that upgrade) and say which one you recommend. Then ask me what I want to do. When we're done, tell me I can exit (/exit): Gnawky then runs the failing scripts again.

Rules. Follow them strictly:
- Do not open .env files, private keys (*.pem, *.key), or any credentials file. Never print secret values.
- Do not change any file until I approve that specific change. Show me the diff first.
- You may re-run the failing scripts to check a fix, but only after I approve.
- Never run \`npm audit fix --force\`, install scripts (including \`npm rebuild\`), \`git commit\`, or \`git push\` unless I ask.
`;
}

async function claudeScreen(s, f, g = null) {
  await launchClaude(s, buildClaudePrompt(s, f, g));
}

/** Starts Claude Code in the project with a task file, after a privacy notice. */
async function launchClaude(s, task, { args = [], notice = null, onStart = null } = {}) {
  header(s);
  if (s.cfg.offline) {
    console.log(c.yellow('Offline mode is on. Asking Claude sends data to Anthropic, so it is turned off.'));
    console.log(c.gray('You can change this in Settings.'));
    await pause();
    return false;
  }
  if (!isAvailable('claude')) {
    console.log('Claude Code is not installed.\n');
    console.log(`  Install it with:  ${c.accent('npm install -g @anthropic-ai/claude-code')}`);
    console.log('  then choose this option again.');
    await pause();
    return false;
  }
  console.log(c.bold('Before you continue: privacy\n'));
  if (notice) {
    for (const line of notice) console.log(line);
    console.log();
  } else {
    console.log('  • This starts Claude Code in this folder.');
    console.log(`  • Claude will read the files Gnawky prepared in ${OUT_DIR}/ (scan results have secret values`);
    console.log('    removed; test logs are not filtered) and may read the source files it needs.');
    console.log('    Anything Claude reads is sent to Anthropic.');
    console.log('  • Claude is told not to open .env files, keys, or files flagged as containing secrets.');
    console.log(c.gray('    That is an instruction, not a hard block. For a hard block, add deny rules'));
    console.log(c.gray('    in Claude Code\'s permission settings.'));
    console.log('  • Claude asks before changing any file.\n');
  }
  if (!(await confirm('Continue?'))) return false;

  ensureOutDir(s.dir);
  fs.writeFileSync(path.join(s.dir, OUT_DIR, 'claude-task.md'), task);
  // A constant prompt is passed, never scanner data, so it is safe even when Windows needs a shell.
  const prompt = `Read ${OUT_DIR}/claude-task.md and follow the instructions in it.`;
  clear();
  const quote = (a) => (IS_WIN ? `"${a}"` : a);
  onStart?.();
  // The prompt goes first: options like --disallowedTools take several values and would swallow it.
  spawnSync(IS_WIN ? 'claude.cmd' : 'claude', [prompt, ...args].map(quote), {
    cwd: s.dir, stdio: 'inherit', shell: IS_WIN,
  });
  s.stale = true; // Claude may have changed files
  return true;
}

// Full-audit findings were already verified by the skill, so they are not triaged again.
const triageable = (s) => s.result.findings.filter((f) => f.tool !== AUDIT_TOOL);

function triaged(s) {
  const all = s.result ? triageable(s) : [];
  const done = all.filter((f) => s.triage.entries[f.fingerprint]).length;
  return done ? c.gray(`  (${done} of ${all.length} done)`) : '';
}

const SEVERITIES_DESC = ['critical', 'high', 'medium', 'low', 'info'];

/** Rough wall-clock estimate: 1-4 minutes per Claude run, `parallel` runs at once. */

const SCOPE_ROWS = ['production', 'dev-only'];
const scopeKey = (f) => (shipsToProd(f) ? 'production' : 'dev-only');

/**
 * Severity, source and production checkboxes. Resolves with { severities, sources, scopes }, or
 * null. By default: critical and high findings that ship to production.
 */
async function chooseTriageFilter(s, pool) {
  const last = s.cfg.triageFilter ?? {};
  const severities = SEVERITIES_DESC.filter((v) => pool.some((f) => f.severity === v));
  const sources = Object.keys(TRIAGE_SOURCES).filter((v) => pool.some((f) => findingSource(f) === v));
  const scopes = SCOPE_ROWS.filter((v) => pool.some((f) => scopeKey(f) === v));
  const keep = (saved, avail, def) => {
    const picked = Array.isArray(saved) ? saved.filter((v) => avail.includes(v)) : def.filter((v) => avail.includes(v));
    return new Set(picked.length ? picked : avail);
  };
  const sev = keep(last.severities, severities, ['critical', 'high']);
  const src = keep(last.sources, sources, sources);
  const scp = keep(last.scopes, scopes, ['production']);
  const keyOf = { sev: (f) => f.severity, src: findingSource, scp: scopeKey };
  const rows = [
    { heading: 'Severity' },
    ...severities.map((v) => ({ set: sev, key: 'sev', value: v })),
    { heading: '' },
    { heading: 'Source' },
    ...sources.map((v) => ({ set: src, key: 'src', value: v })),
    ...(scopes.length > 1 ? [
      { heading: '' },
      { heading: 'Production (dev-only = only devDependencies bring it in)' },
      ...scopes.map((v) => ({ set: scp, key: 'scp', value: v })),
    ] : []),
  ];
  const picked = () => pool.filter((f) => sev.has(f.severity) && src.has(findingSource(f)) && scp.has(scopeKey(f)));
  const view = {
    title: () => {
      const todo = picked();
      const items = triageItems(todo);
      const b = batchCount(items);
      return `${c.bold('What should Claude triage?')}\n`
        + (todo.length
          ? c.green(`${todo.length} finding(s) → ${items.length} item(s) → ${b} Claude run(s)`) + c.gray(`  ·  ${triageEstimate(b, 1)} one at a time`)
          : c.yellow('Nothing selected')) + '\n';
    },
    items: () => rows.map((r) => {
      if ('heading' in r) return r;
      const inPool = pool.filter((f) => keyOf[r.key](f) === r.value);
      let extra = '';
      if (r.value === 'dependencies') extra = c.gray(` → ${triageItems(inPool).length} package(s)`);
      if (r.value === 'secrets') extra = c.gray(` → ${triageItems(inPool).length} file(s)`);
      return { label: `${r.value.padEnd(14)} ${String(inPool.length).padStart(5)}${extra}`, state: r.set.has(r.value) ? 'on' : 'off' };
    }),
    toggle: (i) => {
      const r = rows[i];
      if (r.set.has(r.value)) r.set.delete(r.value); else r.set.add(r.value);
    },
  };
  for (;;) {
    header(s);
    if ((await checklist(view)) === null) return null;
    if (picked().length) return { severities: [...sev], sources: [...src], scopes: [...scp] };
    console.log(c.yellow('\nNothing to triage with this selection. Tick at least one option in each section.'));
    await pause();
  }
}

/** Read-only Claude run that gives every finding a verdict and an urgency. */
async function triageScreen(s, { fromReview = false } = {}) {
  header(s);
  const blocked = s.cfg.offline
    ? 'Offline mode is on. Triage sends data to Anthropic, so it is turned off (change it in Settings).'
    : !isAvailable('claude') ? 'Claude Code is not installed. Install it with: npm install -g @anthropic-ai/claude-code'
    : IS_WIN ? 'Claude triage is not supported on Windows yet. Use "Ask Claude for help" instead.'
    : null;
  if (blocked) {
    console.log(c.yellow(blocked));
    await pause();
    return;
  }

  const all = triageable(s);
  const fresh = all.filter((f) => !s.triage.entries[f.fingerprint]);
  console.log(c.bold('Claude triage\n'));
  console.log('  Claude reads your code and decides, for each finding, whether it is a real issue');
  console.log('  for this project and how urgent it is. Its answers are suggestions: nothing is');
  console.log('  fixed or ignored automatically.\n');
  console.log(`  ${all.length - fresh.length} of ${all.length} findings already have a verdict.\n`);
  const scope = await select('What should Claude check?', [
    { label: `Only findings without a verdict (${fresh.length})`, value: 'new', disabled: !fresh.length },
    { label: `All findings again (${all.length})`, value: 'all' },
    { label: 'Show the current results', value: 'show', disabled: fresh.length === all.length },
    { label: 'Back', value: null },
  ]);
  if (!scope) return;
  if (scope === 'show') return triageResults(s, null);

  const pool = scope === 'new' ? fresh : all;
  const filter = await chooseTriageFilter(s, pool);
  if (!filter) return;
  const todo = pool.filter((f) => filter.severities.includes(f.severity) && filter.sources.includes(findingSource(f)) && filter.scopes.includes(scopeKey(f)));
  const items = triageItems(todo);
  const batches = batchCount(items);

  header(s);
  console.log(`${todo.length} finding(s) in ${items.length} item(s), ${batches} Claude run(s) of up to 25 items.\n`);
  const lastParallel = s.cfg.triageFilter?.parallel ?? 1;
  const choices = [1, 2, 3].filter((n) => n <= MAX_PARALLEL);
  const parallel = batches < 2 ? 1 : await select('How many Claude runs at the same time?', [
    ...choices.map((n) => ({
      label: `${n} at a time  ${c.gray(`${triageEstimate(batches, n)}${n === 1 ? '' : ', same tokens, heavier on rate limits'}`)}`,
      value: n,
      disabled: n > batches,
    })),
    { label: 'Back', value: null },
  ], { initial: Math.max(0, choices.indexOf(Math.min(lastParallel, batches))) });
  if (!parallel) return;
  s.cfg.triageFilter = { ...filter, parallel };
  saveConfig(s.dir, s.cfg);

  header(s);
  console.log(c.bold('Before you continue: privacy and cost\n'));
  console.log(`  • ${todo.length} finding(s) in ${items.length} item(s) (advisories grouped per package, secrets per file), in ${batches} Claude run(s)${parallel > 1 ? `, ${parallel} at a time` : ''}.`);
  console.log('  • Claude gets the scan results (secret values removed) and reads the source files,');
  console.log('    package.json, the lockfile and node_modules it needs. All of it is sent to Anthropic.');
  console.log('  • Claude can only read and search files: it cannot edit files or run commands.');
  console.log('  • Reading .env files, keys and .npmrc is blocked. Files flagged as containing secrets');
  console.log('    are blocked too; Claude reads a copy with the flagged lines hidden instead.');
  console.log(c.gray(`  • Rough estimate: ${triageEstimate(batches, parallel)}. It uses your Claude plan or API credits.`));
  console.log(c.gray('    Verdicts are saved after every run, so stopping halfway keeps what is done.\n'));
  if (!(await confirm('Start triage?'))) return;

  console.log();
  const started = Date.now();
  let state = { done: 0, running: 0, total: batches };
  const line = () => `  Claude is reviewing: ${state.done} of ${state.total} run(s) done${state.running ? `, ${state.running} running` : ''}… ${fmtDuration((Date.now() - started) / 1000)}`;
  const draw = () => process.stdout.write(`\r\x1b[2K${line()}`);
  const tick = setInterval(draw, 1000);
  const { triage, summary } = await runTriage(s.dir, todo, all, {
    parallel,
    onProgress: (p) => { state = p; draw(); },
  }).finally(() => clearInterval(tick));
  process.stdout.write('\n');
  s.triage = triage;
  writeReports(s.dir, s.result);
  return triageResults(s, { ...summary, seconds: Math.round((Date.now() - started) / 1000) }, { fromReview });
}

/** fromReview: started from Review & fix, so "review" returns 'review' to it instead of starting a new one. */
async function triageResults(s, summary, { fromReview = false } = {}) {
  for (;;) {
    header(s);
    const all = triageable(s);
    const done = all.filter((f) => s.triage.entries[f.fingerprint]);
    const count = (fn) => done.filter((f) => fn(s.triage.entries[f.fingerprint])).length;
    const now = triageOrder(all, s.triage).filter((f) => {
      const t = s.triage.entries[f.fingerprint];
      return t && t.verdict !== 'false-positive' && t.urgency === 'now';
    });
    console.log(c.bold("Claude's triage") + c.gray('  (suggestions: check the reasons before acting)\n'));
    if (summary) {
      console.log(`  Checked ${summary.triaged} finding(s) in ${summary.seconds}s${summary.cost ? c.gray(`  ·  ≈ $${summary.cost.toFixed(2)} at API prices`) : ''}`);
      if (summary.missing) console.log(c.yellow(`  ${summary.missing} finding(s) got no verdict. Run triage again for "findings without a verdict".`));
      for (const e of summary.errors) console.log(c.red(`  ✖ ${e}`));
      if (summary.redacted) console.log(c.gray(`  Claude read ${summary.redacted} file(s) flagged for secrets as redacted copies (flagged lines hidden, copies deleted).`));
      if (summary.blocked) console.log(c.yellow(`  ${summary.blocked} file(s) flagged for secrets stayed blocked (no safe copy), so findings in them may say "needs a human".`));
      if (summary.denials) console.log(c.gray(`  Claude tried to open ${summary.denials} blocked file(s); the reads were refused.`));
      console.log();
    }
    console.log(`  ${c.bold(c.red(`${now.length} fix now`))}  ·  ${count((t) => t.verdict !== 'false-positive' && t.urgency === 'soon')} fix soon  ·  `
      + `${count((t) => t.verdict !== 'false-positive' && t.urgency === 'low')} low priority  ·  ${c.green(`${count((t) => t.verdict === 'false-positive')} likely false positive`)}`
      + `  ·  ${count((t) => t.verdict === 'needs-review')} unsure  ·  ${all.length - done.length} not triaged\n`);
    for (const f of now.slice(0, 8)) {
      console.log(`  ${sevTag(f.severity)} ${f.title}`);
      console.log(c.gray(`      ${s.triage.entries[f.fingerprint].reason}`));
    }
    if (now.length > 8) console.log(c.gray(`  …and ${now.length - 8} more`));
    if (now.length) console.log();

    const pick = await select('Next step', [
      { label: fromReview ? "Start Review & fix in Claude's order (fix now first)" : "Review & fix in Claude's order (fix now first)", value: 'review' },
      { label: 'Browse findings', value: 'view' },
      { label: 'Open HTML report in browser', value: 'html' },
      { label: fromReview ? 'Start Review & fix in the usual order (production first)' : 'Back to menu', value: fromReview ? 'plain' : null },
    ]);
    if (!pick) return fromReview ? 'plain' : undefined;
    if (fromReview && (pick === 'review' || pick === 'plain')) return pick;
    if (pick === 'review') return reviewScreen(s, { claudeOrder: true });
    if (pick === 'view') await viewScreen(s);
    if (pick === 'html' && !openHtmlReport(s)) await pause();
  }
}

/** Re-imports the latest audit into the current results without a full rescan. */
function refreshAudit(s) {
  if (!s.result) return;
  const res = scanAudit(s.dir);
  const imported = filterFindings(s.dir, s.cfg, res.findings ?? []);
  s.result.findings = visibleFindings([...s.result.findings.filter((f) => f.tool !== AUDIT_TOOL), ...imported], s.cfg);
  s.result.tools = [
    ...s.result.tools.filter((t) => t.name !== AUDIT_TOOL),
    res.findings ? { name: AUDIT_TOOL, status: 'ran', count: res.findings.length } : { name: AUDIT_TOOL, status: 'skipped', message: res.skipped },
  ];
  writeReports(s.dir, s.result);
  s.browse = null;
}

async function auditScreen(s) {
  for (;;) {
    header(s);
    const audit = latestAudit(s.dir);
    console.log(c.bold('Full security audit') + c.gray('  (security-audit skill by Cloudflare, MIT, bundled with Gnawky)\n'));
    console.log('  Claude audits the whole codebase for what scanners miss: broken access control,');
    console.log('  injection, data leaking between users, unsafe auth flows. Every candidate is checked');
    console.log('  by a separate verifier; only confirmed findings are imported into Gnawky.\n');
    if (audit) {
      const n = auditCounts(audit);
      const status = audit.status === 'complete' ? c.green('complete')
        : audit.status === 'incomplete' ? c.yellow(`incomplete${audit.incompleteReason ? ` (${audit.incompleteReason})` : ''}`)
        : c.yellow(audit.status);
      console.log(`  Last audit: ${fmtDate(audit.started)}  ·  ${status}${audit.sourceRef ? c.gray(`  ·  commit ${String(audit.sourceRef).slice(0, 8)}`) : ''}`);
      if (audit.scope) console.log(`  Scope: ${scopeSummary(audit.scope)}`);
      console.log(`  ${c.bold(`${n.confirmed} confirmed`)} (imported)  ·  ${n.needsValidation} need validation  ·  ${n.rejected} rejected`);
      console.log(c.gray(`  Reports: ${audit.runDir}\n`));
    } else {
      console.log(c.gray('  No audit yet.\n'));
    }
    const pick = await select('What do you want to do?', [
      { label: audit ? 'Start a new audit' : 'Start the audit', value: 'start' },
      { label: 'Open the audit report (REPORT.md)', value: 'report', disabled: !audit?.report },
      { label: 'Import the latest results again', value: 'import', disabled: !audit },
      { label: 'Back', value: null },
    ]);
    if (!pick) return;
    if (pick === 'report' && !openInBrowser(audit.report)) await pause();
    if (pick === 'import') {
      refreshAudit(s);
      console.log(c.green(`\n✔ Imported. ${s.result.findings.filter((f) => f.tool === AUDIT_TOOL).length} audit finding(s) in the list.`));
      await pause();
    }
    if (pick === 'start') await startAudit(s);
  }
}

const fmtNum = (n) => n.toLocaleString('en-US');

/** Folder picker for a custom audit. Resolves with the selected keys, or null when cancelled. */
async function pickFolders(s, tree, initial) {
  const sel = new Set(initial);
  const trail = []; // folder paths opened, from the root down
  const here = () => tree.byPath.get(trail.at(-1) ?? '');
  const view = {
    title: () => {
      const n = selectedCount(tree, sel);
      const where = trail.length ? `${trail.at(-1)}/` : 'project root';
      return `${c.bold('Folders to audit')}  ${c.gray(`in ${where}`)}\n`
        + `${n ? c.green(`${fmtNum(n)} of ${fmtNum(tree.root.total)} files selected`) : c.gray(`nothing selected yet (${fmtNum(tree.root.total)} files)`)}\n`;
    },
    items: () => itemsOf(here()).map((it) => {
      const name = (it.node ? `${it.node.name}/` : trail.length ? '(files directly in this folder)' : '(files in the project root)').padEnd(32);
      return {
        label: `${it.node ? name : c.gray(name)} ${c.gray(`${fmtNum(it.count).padStart(6)} file${it.count === 1 ? '' : 's'}`)}`,
        state: stateOf(sel, it.key),
        openable: Boolean(it.node?.children.size),
      };
    }),
    toggle: (i) => toggle(sel, tree, itemsOf(here())[i].key),
    open: (i) => {
      const it = itemsOf(here())[i];
      if (!it.node?.children.size) return false;
      trail.push(it.key);
      return true;
    },
    up: () => {
      if (!trail.length) return null;
      const left = trail.pop();
      return Math.max(0, itemsOf(here()).findIndex((it) => it.key === left));
    },
  };
  for (;;) {
    header(s);
    if ((await checklist(view)) === null) return null;
    if (sel.size) return [...sel].sort();
    console.log(c.yellow('\nSelect at least one folder (Space), or press q to go back.'));
    await pause();
  }
}

/** Asks how big the audit should be. Resolves with { mode, profile, paths, budget }, or null. */
async function chooseAuditScope(s) {
  const last = s.cfg.auditScope ?? {};
  header(s);
  const modes = ['quick', 'full', 'custom'];
  const mode = await select('How big an audit?', [
    { label: `Quick   ${c.gray('whole project, one pass (quick profile). Cheapest first look.')}`, value: 'quick' },
    { label: `Full    ${c.gray('whole project, standard profile. Long, many sub-agents.')}`, value: 'full' },
    { label: `Custom  ${c.gray('choose folders, then quick / standard / deep and a budget')}`, value: 'custom' },
    { label: 'Back', value: null },
  ], { initial: Math.max(0, modes.indexOf(last.mode)) });
  if (!mode) return null;
  if (mode !== 'custom') return { mode, profile: SCOPE_MODES[mode].profile, paths: [], budget: null };

  header(s);
  const done = ticker('listing project files');
  const tree = buildTree(projectFiles(s.dir));
  done(`${fmtNum(tree.root.total)} project files`);
  if (!tree.root.total) {
    console.log(c.yellow('No project files found.'));
    await pause();
    return null;
  }
  const paths = await pickFolders(s, tree, validKeys(tree, last.paths));
  if (!paths) return null;

  header(s);
  console.log(`Folders: ${paths.map(shortKey).join(', ')}  ${c.gray(`(${fmtNum(selectedCount(tree, new Set(paths)))} files)`)}\n`);
  const profiles = Object.keys(PROFILES);
  const profile = await select('Which profile?', [
    ...profiles.map((p) => ({ label: `${p.padEnd(9)} ${c.gray(PROFILES[p])}`, value: p })),
    { label: 'Back', value: null },
  ], { initial: Math.max(0, profiles.indexOf(last.profile ?? 'quick')) });
  if (!profile) return null;

  console.log(c.gray('\nA budget caps the number of sub-agents the audit may start. The skill needs about'));
  console.log(c.gray('6-8 for the minimum (reconnaissance, coverage checks, one verifier); it stops cleanly'));
  console.log(c.gray('and marks the run incomplete when the budget runs out.'));
  let budget = null;
  for (;;) {
    const def = last.budget ? ` ${c.gray(`[${last.budget}]`)}` : '';
    const a = await ask(`Max sub-agents (Enter = ${last.budget ? 'same as last time' : 'no limit'}, 0 = no limit)${def}: `);
    if (a === '') { budget = last.budget ?? null; break; }
    if (/^\d+$/.test(a)) { budget = Number(a) || null; break; }
    console.log(c.yellow('Type a whole number.'));
  }
  return { mode, profile, paths, budget };
}

async function startAudit(s) {
  if (!s.result) {
    header(s);
    console.log(c.yellow('Run a scan first: the audit uses the scan results as leads.'));
    await pause();
    return;
  }
  const scope = await chooseAuditScope(s);
  if (!scope) return;
  s.cfg.auditScope = scope;
  saveConfig(s.dir, s.cfg);

  const dir = nextAuditRun(s.dir);
  const shown = dir.startsWith(os.homedir()) ? path.join('~', path.relative(os.homedir(), dir)) : dir;
  const secretFiles = [...new Set(s.result.findings.filter((f) => f.tool === 'gitleaks').map((f) => f.file).filter(Boolean))];
  const cost = scope.profile === 'quick'
    ? [`  • ${c.bold('It takes a while and uses tokens')}, with several sub-agents, on your Claude plan or API credits.`]
    : [`  • ${c.bold('It takes a while and uses a lot of tokens')}: on a real project often 30 minutes or more,`,
      '    with many sub-agents, on your Claude plan or API credits.'];
  const notice = [
    `  • Scope: ${c.bold(scopeSummary(scope))}`,
    '  • This starts Claude Code in this folder with the security-audit skill.',
    `  • Claude reads the ${scope.paths.length ? 'selected folders (and code they call)' : 'whole codebase'}. Anything Claude reads is sent to Anthropic.`,
    ...cost,
    `  • Reports are written outside the project, to ${shown}.`,
    '    Claude is told not to change project files, and asks before tool use as usual.',
    '  • Reading .env files, keys, .npmrc and files flagged as containing secrets is blocked.',
    '  • When it is done, type /exit in Claude to come back; Gnawky imports the confirmed findings.',
  ];
  const launched = await launchClaude(s, buildAuditTask(s, dir, scope), {
    args: ['--plugin-dir', PLUGIN_DIR, '--disallowedTools', secretDenyRules(s.dir, secretFiles).join(',')],
    notice,
    onStart: () => recordAuditRun(s.dir, dir, scope),
  });
  if (!launched) return;
  refreshAudit(s);
  s.stale = false; // the audit doesn't change project files
}

async function ignoredScreen(s) {
  for (;;) {
    header(s);
    const list = safeIgnores(s.dir);
    if (!list.length) {
      console.log('No ignored findings.');
      await pause();
      return;
    }
    const pick = await select(`Ignored findings (${list.length}). Choose one to restore it`, [
      ...list.map((i) => ({ label: `${i.title ?? i.fingerprint}  ${c.gray(`${i.date ?? ''}: ${i.reason}`)}`, value: i })),
      { label: 'Back', value: null },
    ]);
    if (!pick) return;
    if (await confirm(`Restore "${pick.title ?? pick.fingerprint}"? It will show up again on the next scan.`)) {
      removeIgnore(s.dir, pick.fingerprint);
      s.stale = true;
    }
  }
}

async function reportScreen(s) {
  header(s);
  const file = reportFile(s.dir);
  try {
    console.log(fs.readFileSync(file, 'utf8'));
  } catch {
    console.log('No report yet. Run a scan first.');
  }
  const html = htmlReportFile(s.dir);
  console.log(c.gray(`Saved at ${file} (also security-report.html and findings.json next to it).`));
  console.log(c.gray('It lists your weak spots: keep it private, don\'t upload it anywhere public.\n'));
  if (!fs.existsSync(html) && !s.result) return pause();
  const pick = await select('Report', [
    { label: 'Open HTML report in browser', value: 'open' },
    { label: 'Back', value: 'back' },
  ]);
  if (pick === 'open' && !openHtmlReport(s)) await pause();
}

/** Rebuilds the HTML report from the current results (so it has the latest page code), then opens it. */
function openHtmlReport(s) {
  if (s.result) writeReports(s.dir, s.result);
  return openInBrowser(htmlReportFile(s.dir));
}

function openInBrowser(file) {
  const [cmd, args] =
    process.platform === 'darwin' ? ['open', [file]]
    : IS_WIN ? ['explorer', [file]]
    : ['xdg-open', [file]];
  const r = spawnSync(cmd, args, { stdio: 'ignore' });
  // explorer.exe exits with 1 even on success, so only a launch error counts there.
  if (!r.error && (IS_WIN || !r.status)) return true;
  console.log(c.yellow(`Could not open a browser. Open this file yourself: ${file}`));
  return false;
}

async function settingsScreen(s) {
  const onoff = (v) => (v ? c.green('on') : c.gray('off'));
  const hookFile = rcFile();
  for (;;) {
    const commitHook = hookTarget(s.dir);
    const pushHook = hookTarget(s.dir, 'pre-push');
    header(s);
    const pick = await select(`Settings ${c.gray(`(saved in ${OUT_DIR}/config.json)`)}`, [
      { label: `Minimum severity to show: ${c.bold(s.cfg.minSeverity)}`, value: 'sev' },
      { label: `Offline mode: ${onoff(s.cfg.offline)}  ${c.gray('(nothing leaves this computer)')}`, value: 'offline' },
      { label: `Scanner ${auditName(s.pm)}: ${onoff(s.cfg.scanners['npm-audit'])}`, value: 'npm-audit' },
      ...(usesNext(s.dir) ? [{ label: `Scanner Next.js bundled React: ${onoff(s.cfg.scanners['next-bundled-react'])}`, value: 'next-bundled-react' }] : []),
      { label: `Scanner gitleaks: ${onoff(s.cfg.scanners.gitleaks)}`, value: 'gitleaks' },
      { label: `Scanner semgrep: ${onoff(s.cfg.scanners.semgrep)}`, value: 'semgrep' },
      { label: `Semgrep rules: ${s.cfg.semgrepConfigs.join(', ')}`, value: 'rules' },
      { label: `Semgrep skips test and mock files: ${onoff(s.cfg.semgrepSkipTests !== false)}  ${c.gray('(much faster; gitleaks still checks them)')}`, value: 'tests' },
      { label: `Check packages before npm install / yarn add: ${hookFile ? onoff(isHookInstalled(hookFile)) : c.gray('needs zsh or bash')}  ${c.gray(`(all projects${hookFile ? `, ${hookFile.replace(os.homedir(), '~')}` : ''})`)}`, value: 'hook', disabled: !hookFile },
      ...(commitHook ? [{ label: `Pre-commit dependency check: ${commitHook.file ? onoff(isCommitHookOn(commitHook)) : c.gray(`add it to ${snippetTarget(commitHook)}`)}  ${c.gray(`(${commitHookWhere(commitHook)})`)}`, value: 'commit-hook' }] : []),
      ...(pushHook ? [{ label: `Pre-push production warning: ${pushHook.file ? onoff(isCommitHookOn(pushHook)) : c.gray(`add it to ${snippetTarget(pushHook)}`)}  ${c.gray(`(${commitHookWhere(pushHook)})`)}`, value: 'push-hook' }] : []),
      { label: `Offer a Claude triage before Review & fix: ${onoff(s.cfg.askTriage !== false)}  ${c.gray('(when nothing is triaged yet)')}`, value: 'askTriage' },
      { label: 'Run setup again (detect stack, install tools)', value: 'setup' },
      { label: 'Reset to defaults', value: 'reset' },
      { label: 'Back', value: null },
    ]);
    if (!pick) return;
    if (pick === 'sev') {
      const v = await select('Show findings of at least this severity', SEVERITY_ORDER.map((x) => ({ label: x, value: x })));
      if (v) s.cfg.minSeverity = v;
    } else if (pick === 'offline') {
      s.cfg.offline = !s.cfg.offline;
    } else if (pick === 'askTriage') {
      s.cfg.askTriage = s.cfg.askTriage === false;
    } else if (pick === 'tests') {
      s.cfg.semgrepSkipTests = s.cfg.semgrepSkipTests === false;
    } else if (pick === 'rules') {
      console.log(c.gray('\nRegistry rulesets (like p/javascript) or local rule files (like ./rules.yml).'));
      console.log(c.gray('In offline mode only local files are used.'));
      const v = await ask('Comma-separated list (empty = keep current): ');
      if (v) s.cfg.semgrepConfigs = v.split(',').map((x) => x.trim()).filter(Boolean);
    } else if (pick === 'hook') {
      await packageCheckScreen(s, hookFile);
      continue;
    } else if (pick === 'commit-hook') {
      await commitHookScreen(s, commitHook);
      continue;
    } else if (pick === 'push-hook') {
      await commitHookScreen(s, pushHook);
      continue;
    } else if (pick === 'setup') {
      await setupScreen(s);
      continue;
    } else if (pick === 'reset') {
      if (!(await confirm('Reset all settings?'))) continue;
      s.cfg = structuredClone(DEFAULT_CONFIG);
    } else {
      s.cfg.scanners[pick] = !s.cfg.scanners[pick];
    }
    saveConfig(s.dir, s.cfg);
    s.stale = true;
  }
}

/** Where a git hook (pre-commit or pre-push) lives, for labels. */
function commitHookWhere(t) {
  if (t.kind === 'husky') return 'husky, shared with your team';
  if (t.kind === 'husky4') return `husky, in ${path.relative(t.root, t.config)}, shared if committed`;
  if (t.kind === 'lefthook') return 'lefthook.yml';
  if (t.kind === 'custom') return `${path.relative(t.root, t.file)}${t.shared ? ', shared if committed' : ''}`;
  return 'this clone only';
}

function explainCommitHook() {
  console.log(c.bold('Pre-commit dependency check\n'));
  console.log('When a commit changes package-lock.json or yarn.lock, Gnawky audits the dependencies in the');
  console.log('commit and compares them with the last commit. It blocks the commit only when it adds new');
  console.log('high or critical findings, so known issues you haven\'t fixed yet never block anyone.');
  console.log(c.gray('\nIgnored findings (with a reason) don\'t block. Skip it once with git commit --no-verify.'));
  console.log(c.gray('Without a network, in offline mode, or if gnawky isn\'t installed, the commit goes through.\n'));
}

function explainPushHook() {
  console.log(c.bold('Pre-push production warning\n'));
  console.log('Before every git push, Gnawky lists the dependencies with critical or high advisories that ship');
  console.log('to production (brought in by dependencies, not only devDependencies), old ones included.');
  console.log('It only warns: the push always goes through. The pre-commit check is the one that blocks.');
  console.log(c.gray('\nIt audits on every push (a few seconds), so newly published advisories show up. Without a network'));
  console.log(c.gray('it shows the last results, with their date. Ignored findings are left out. Offline mode skips it.\n'));
}

/** Adds the hook (shell lines in the pre-commit or pre-push script). Returns true if it is on afterwards. */
function turnOnCommitHook(t) {
  installHook(t);
  const file = path.relative(t.root, t.file);
  console.log(c.green(`\n✔ Added to ${file}.`));
  if (t.kind === 'husky') console.log(`Commit ${c.bold(file)} so your team gets it too.`);
  else if (t.kind === 'local') console.log(c.gray('It works in this clone only. To share it with your team, use husky, or turn it on in each clone.'));
  else if (t.shared) console.log(`Commit ${c.bold(file)} so your team gets it too.`);
  return true;
}

/** Where the user adds the snippet by hand, for hooks Gnawky can't edit (t.file is null). */
const snippetTarget = (t) => (t.kind === 'husky4' ? path.relative(t.root, t.config) : 'lefthook.yml');

/** What turning the hook on changes, for confirm prompts. */
const hookChange = (t) => (t.kind === 'husky4'
  ? `adds a command to the "${t.hook}" hook in ${path.relative(t.root, t.file)}`
  : `adds a marked block to ${path.relative(t.root, t.file)}`);

/** Prints the lines to add by hand: lefthook, or a husky 1-4 config in JS or YAML. */
function printHookSnippet(t) {
  if (t.kind !== 'husky4') return printLefthookSnippet(t.hook);
  const file = path.relative(t.root, t.config);
  console.log(`This project configures husky in ${c.bold(file)}, which Gnawky doesn't edit. Add this to the`);
  console.log(`${c.bold('hooks')} section there, in front of the existing ${c.bold(`"${t.hook}"`)} command if there is one:\n`);
  console.log(husky4Snippet(t.hook).split('\n').map((l) => `  ${l}`).join('\n'));
  console.log();
}

function printLefthookSnippet(hook = 'pre-commit') {
  console.log('This project uses lefthook, which rewrites the hook scripts itself. Add this to lefthook.yml');
  console.log(`(merge it into an existing ${c.bold(`${hook}:`)} section), then run ${c.bold('lefthook install')}:\n`);
  console.log(lefthookSnippet(hook).split('\n').map((l) => `  ${l}`).join('\n'));
  console.log();
}

/** Turns a git hook from githook.js (pre-commit or pre-push) on or off for this project. */
async function commitHookScreen(s, t) {
  header(s);
  if (t.hook === 'pre-push') explainPushHook();
  else explainCommitHook();
  if (!t.file) {
    printHookSnippet(t);
  } else if (!isCommitHookOn(t)) {
    if (await confirm(`Turn it on (${hookChange(t)})?`)) turnOnCommitHook(t);
    else return;
  } else {
    if (!(await confirm(`It's on. Turn it off (removes ${t.kind === 'husky4' ? 'its command' : 'the block'} from ${path.relative(t.root, t.file)})?`))) return;
    uninstallHook(t);
    console.log(c.green('\n✔ Removed.'));
  }
  await pause();
}

/** Turns the shell functions from shellhook.js on or off. They live in the user's shell startup file, not the project. */
async function packageCheckScreen(s, file) {
  header(s);
  const short = file.replace(os.homedir(), '~');
  const on = isHookInstalled(file);
  console.log(c.bold('Check packages before npm install / yarn add\n'));
  console.log('When you run (or paste) a command that adds packages, like `npm install express` or');
  console.log('`yarn add lodash`, Gnawky first resolves the new packages without installing them and checks:');
  console.log('  • known vulnerabilities and malware advisories (high and critical ask before installing)');
  console.log(`  • versions published in the last 2 days, before most malicious releases are caught`);
  console.log('  • packages that run install scripts (shown, no question)');
  console.log(c.gray('\nOther commands (npm install, npm run, yarn build, …) run unchanged. Skip it once with'));
  console.log(c.gray('GNAWKY_SKIP=1 npm install <pkg>. Publish dates come from deps.dev, only for public npm packages.'));
  console.log(c.gray(`It adds a few lines to ${short} and applies to all projects on this computer.\n`));
  if (!on) {
    if (!(await confirm(`Turn it on (adds a marked block to ${short})?`))) return;
    install(file);
    console.log(c.green(`\n✔ Added to ${short}.`) + ` Open a new terminal, or run: ${c.bold(`source ${short}`)}`);
  } else {
    if (!(await confirm(`It's on. Turn it off (removes the block from ${short})?`))) return;
    uninstall(file);
    console.log(c.green(`\n✔ Removed from ${short}.`) + ' Open a new terminal for it to take effect.');
  }
  await pause();
}

// ------------------------------------------------------------------ setup

const STEPS = 4;
const stepTitle = (n, title) => console.log(`${c.gray(`Step ${n} of ${STEPS}`)}  ${c.bold(title)}\n`);
const listOr = (xs, none = c.gray('none detected')) => (xs.length ? xs.join(', ') : none);

function printProject(p) {
  const row = (k, v) => console.log(`  ${c.gray(k.padEnd(12))}${v}`);
  row('Project', p.hasPackageJson ? `${c.bold(p.name)} ${c.gray(`(${p.depCount} dependencies)`)}` : c.yellow('no package.json'));
  row('Language', p.typescript ? 'TypeScript' : 'JavaScript');
  row('Frameworks', listOr(p.frameworks));
  if (p.databases.length) row('Databases', p.databases.join(', '));
  if (p.auth.length) row('Auth', p.auth.join(', '));
  const extras = [p.docker && 'Docker', p.workflows && `GitHub Actions (${p.workflows} workflow${p.workflows > 1 ? 's' : ''})`].filter(Boolean);
  if (extras.length) row('Also', extras.join(', '));
  const LOCK_ROWS = {
    npm: `${c.green('✔')} package-lock.json`,
    yarn: `${c.green('✔')} yarn.lock ${c.gray('(Yarn 1, checked with yarn audit)')}`,
    'yarn-berry': c.yellow('⚠ yarn.lock from Yarn 2+: not supported yet, so dependencies are not checked'),
    pnpm: c.yellow('⚠ pnpm-lock.yaml: not supported yet, so dependencies are not checked'),
  };
  row('Lockfile', LOCK_ROWS[p.lockfile]
    ?? c.yellow('⚠ none: the dependency audit needs one (npm install --package-lock-only --ignore-scripts, or yarn install)'));
  row('Git', p.git ? `${c.green('✔')} repository` : c.yellow('⚠ not a git repository: automatic fixes need one (git init)'));
  for (const e of p.envFiles) {
    row('Secrets', e.ignored === false
      ? c.red(`✖ ${e.file} is NOT ignored by git: it could be committed with your secrets`)
      : `${c.green('✔')} ${e.file} ${c.gray(e.ignored ? 'is ignored by git' : 'found')}`);
  }
  console.log();
}

function recommendTools(p) {
  const envNote = p.envFiles.length ? ` You have ${p.envFiles.map((e) => e.file).join(', ')}.` : '';
  const stack = [p.typescript ? 'TypeScript' : 'JavaScript', ...p.frameworks].join(' / ');
  return [
    { t: tool(p.lockfile === 'yarn' ? 'yarn' : 'npm'), level: 'required', reason: `Checks your ${p.depCount} dependencies for known vulnerabilities.` },
    { t: tool('git'), level: 'recommended', reason: 'Lets Gnawky make fixes on a separate branch you can throw away.' },
    { t: tool('gitleaks'), level: 'recommended', reason: `Finds API keys, passwords and tokens in your files and git history.${envNote}` },
    { t: tool('semgrep'), level: 'recommended', reason: `Finds risky code (injection, XSS, unsafe eval) with rules for ${stack}.` },
    { t: tool('claude'), level: 'optional', reason: 'Explains findings in plain language and proposes fixes ("Ask Claude").' },
  ];
}

/** Offers to install one missing tool. Returns true if it is installed afterwards. */
async function offerInstall(t) {
  const cmd = installCommand(t);
  if (!cmd) {
    console.log(`    ${c.gray('install it yourself:')} ${t.hint}`);
    return false;
  }
  const choice = await select(`Install ${t.cmd}?`, [
    { label: `Install now  ${c.gray(`(${cmd[0]} ${cmd[1].join(' ')})`)}`, value: 'install' },
    { label: 'Skip', value: 'skip' },
  ]);
  if (choice !== 'install') return false;
  console.log(c.gray(`\n$ ${cmd[0]} ${cmd[1].join(' ')}`));
  const ok = installTool(t);
  console.log(ok
    ? c.green(`\n✔ ${t.cmd} installed: ${toolVersion(t.cmd)}\n`)
    : c.red(`\n✖ ${t.cmd} is still not available. If the install succeeded, open a new terminal and start Gnawky again.\n`));
  return ok;
}

/** Setup step 3: offers to turn on the package check (src/shellhook.js). Returns true if it is on afterwards. */
async function offerPackageCheck(file) {
  const short = file.replace(os.homedir(), '~');
  const choice = await select('Turn on the package check?', [
    { label: `Turn on now  ${c.gray(`(adds a marked block to ${short}; Settings turns it off)`)}`, value: 'on' },
    { label: 'Skip', value: 'skip' },
  ]);
  if (choice !== 'on') return false;
  install(file);
  console.log(c.green(`\n✔ Package check added to ${short}.`) + ' It works in terminals you open from now on.\n');
  return true;
}

/** Setup step 2: online or offline. Resolves 'online', 'offline', or null (back). */
async function networkStep(s) {
  header(s, { logo: true, below: 27 }); // the step's lines plus the menu; the logo hides on short terminals
  stepTitle(2, 'Network access');
  console.log('Gnawky runs on this computer. Some checks need the internet:\n');
  console.log(`  ${c.bold('Online')} ${c.gray('(recommended)')}`);
  console.log('    • npm/yarn audit sends your dependency list (names and versions)');
  console.log('      to the npm registry, like npm install does');
  console.log('    • semgrep downloads its rulesets (metrics off)');
  console.log('    • AI tools can send code to Anthropic, only when you start them,');
  console.log('      after a privacy notice');
  console.log(c.gray('    Your source code is never uploaded by a scan.\n'));
  console.log(`  ${c.bold('Offline')}`);
  console.log('    • nothing leaves this computer');
  console.log('    • only gitleaks (secrets) runs; the dependency audit and semgrep are');
  console.log('      skipped unless you add a local semgrep rules file');
  console.log('    • AI tools are turned off\n');
  const offline = s.cfg.offline || s.flags?.offline;
  return select('How should Gnawky work in this project?', [
    { label: 'Online (recommended)', value: 'online' },
    { label: 'Offline', value: 'offline' },
  ], { initial: offline ? 1 : 0 });
}

async function setupScreen(s, { firstRun = false } = {}) {
  header(s, { logo: true });
  console.log(c.bold(firstRun ? 'Welcome to Gnawky!' : 'Setup') + '\n');
  console.log(`Let's set Gnawky up for ${c.bold(s.pkg?.name ?? path.basename(s.dir))}. It takes about a minute:\n`);
  console.log(`  1. Look at your project to see which technologies it uses`);
  console.log(c.gray('     (reads package.json and file names only; nothing leaves this computer)'));
  console.log(s.fromWorkspace ? `  2. Use the workspace's network choice (${s.flags.offline ? 'offline' : 'online'})` : '  2. Choose whether Gnawky may use the internet');
  console.log('  3. Recommend the scanners that fit it, and install the ones you want');
  console.log(c.gray('     (plus checks of new packages before npm install / yarn add, and before git commit)'));
  console.log(fromWorkspaceScan(s) ? '  4. Use the workspace scan, or scan fully (adds secrets and code checks)' : '  4. Run your first security scan');
  console.log(c.gray('\n  Scanning is read-only: nothing in your project changes unless you approve a fix.\n'));
  const start = await select('Ready?', [
    { label: 'Start setup', value: 'start' },
    { label: 'Skip setup (you can run it later from Settings)', value: 'skip' },
  ]);
  if (start === null) return; // back: ask again next time
  if (start === 'skip') {
    saveConfig(s.dir, s.cfg);
    return;
  }

  // Step 1: the project
  header(s, { logo: true });
  stepTitle(1, 'Your project');
  const p = detectProject(s.dir);
  printProject(p);
  await pause();

  // Step 2: network access (opened from a workspace: its choice applies, no need to ask again)
  if (s.fromWorkspace) {
    s.cfg.offline = Boolean(s.flags.offline);
  } else {
    const network = await networkStep(s);
    if (network === null) return; // back: nothing saved, setup runs again next time
    s.cfg.offline = network === 'offline';
  }

  // Step 3: tools
  header(s, { logo: true });
  stepTitle(3, 'Recommended tools');
  const recs = recommendTools(p).map((r) => ({ ...r, version: toolVersion(r.t.cmd) }));
  for (const { t, level, reason, version } of recs) {
    const icon = version ? c.green('✔') : level === 'optional' ? c.gray('–') : c.red('✖');
    const tag = level === 'optional' ? c.gray('optional') : level === 'required' ? c.gray('required') : c.accent('recommended');
    console.log(`  ${icon} ${c.bold(t.cmd.padEnd(9))} ${version ? c.gray(version) : c.yellow('not installed')}  ${tag}`);
    console.log(`      ${c.gray(reason)}`);
  }
  // Not a scanner: shell functions that check packages before npm install <pkg> / yarn add <pkg>.
  const hookFile = rcFile();
  const hookOn = Boolean(hookFile) && isHookInstalled(hookFile);
  const hookState = hookOn ? c.gray(`on (${hookFile.replace(os.homedir(), '~')})`) : hookFile ? c.yellow('off') : c.gray('needs zsh or bash');
  console.log(`  ${hookOn ? c.green('✔') : hookFile ? c.red('✖') : c.gray('–')} ${c.bold('pkg check')} ${hookState}  ${hookFile ? c.accent('recommended') : c.gray('optional')}`);
  console.log(`      ${c.gray('Checks new packages before npm install <pkg> / yarn add <pkg>, in all projects.')}`);
  // Not a scanner either: the git hook that blocks commits adding vulnerable dependencies.
  const commitHook = p.lockfile ? hookTarget(s.dir) : null;
  const commitOn = Boolean(commitHook) && isCommitHookOn(commitHook);
  if (commitHook) {
    const state = commitOn ? c.gray(`on (${commitHookWhere(commitHook)})`) : !commitHook.file ? c.yellow(`add it to ${snippetTarget(commitHook)}`) : c.yellow('off');
    console.log(`  ${commitOn ? c.green('✔') : c.red('✖')} ${c.bold('pre-commit')} ${state}  ${c.accent('recommended')}`);
    console.log(`      ${c.gray('Blocks commits that add dependencies with new high or critical advisories.')}`);
  }
  const pushHook = p.lockfile ? hookTarget(s.dir, 'pre-push') : null;
  const pushOn = Boolean(pushHook) && isCommitHookOn(pushHook);
  if (pushHook) {
    const state = pushOn ? c.gray(`on (${commitHookWhere(pushHook)})`) : !pushHook.file ? c.yellow(`add it to ${snippetTarget(pushHook)}`) : c.yellow('off');
    console.log(`  ${pushOn ? c.green('✔') : c.red('✖')} ${c.bold('pre-push')}   ${state}  ${c.accent('recommended')}`);
    console.log(`      ${c.gray('Warns before a push about critical/high advisories that ship to production. Never blocks.')}`);
  }
  console.log();
  if (s.cfg.offline) {
    if (recs.some((r) => r.t.cmd === 'semgrep')) {
      console.log(c.gray('Offline: semgrep needs a local rules file (Settings › Semgrep rules), otherwise it is skipped.'));
    }
    if (recs.some((r) => !r.version && r.level !== 'required')) {
      console.log(c.gray('Offline mode only limits scans. Installing a tool uses the internet once, if you choose to.'));
    }
    console.log();
  }
  const missing = recs.filter((r) => !r.version && r.level !== 'required');
  const offerHook = Boolean(hookFile) && !hookOn;
  const offerCommit = Boolean(commitHook) && !commitOn;
  const offerPush = Boolean(pushHook) && !pushOn;
  if (!missing.length && !offerHook && !offerCommit && !offerPush) {
    console.log(c.green('All set: every tool is installed.\n'));
    await pause();
  } else {
    if (process.platform === 'darwin' && !isAvailable('brew')) {
      console.log(c.gray('Tip: with Homebrew (https://brew.sh) Gnawky can install these for you.\n'));
    }
    for (const { t } of missing) {
      console.log(`${c.bold(t.cmd)}: ${c.gray(t.why)}`);
      await offerInstall(t);
      console.log();
    }
    if (offerHook) {
      console.log(`${c.bold('pkg check')}: ${c.gray('looks for vulnerabilities, malware and brand-new versions before installing')}`);
      if (s.cfg.offline) console.log(c.gray('It is skipped in projects set to offline, like this one.'));
      await offerPackageCheck(hookFile);
      console.log();
    }
    if (offerCommit) {
      console.log(`${c.bold('pre-commit')}: ${c.gray(`blocks commits that add vulnerable dependencies (${commitHookWhere(commitHook)})`)}`);
      if (!commitHook.file) printHookSnippet(commitHook);
      else if ((await select('Turn on the pre-commit check?', [
        { label: `Turn on now  ${c.gray(`(${hookChange(commitHook)}; Settings turns it off)`)}`, value: 'on' },
        { label: 'Skip', value: 'skip' },
      ])) === 'on') turnOnCommitHook(commitHook);
      console.log();
    }
    if (offerPush) {
      console.log(`${c.bold('pre-push')}: ${c.gray(`warns about critical/high advisories that ship to production (${commitHookWhere(pushHook)})`)}`);
      if (!pushHook.file) printHookSnippet(pushHook);
      else if ((await select('Turn on the pre-push warning?', [
        { label: `Turn on now  ${c.gray(`(${hookChange(pushHook)}; Settings turns it off)`)}`, value: 'on' },
        { label: 'Skip', value: 'skip' },
      ])) === 'on') turnOnCommitHook(pushHook);
      console.log();
    }
    await pause();
  }

  // Step 4: rules and first scan
  s.cfg.semgrepConfigs = semgrepRulesFor(p);
  saveConfig(s.dir, s.cfg);
  header(s, { logo: true });
  stepTitle(4, 'First scan');
  console.log(`Settings saved in ${c.bold(`${OUT_DIR}/config.json`)} ${c.gray('(the folder is ignored by git)')}:`);
  console.log(`  ${c.gray('Semgrep rules'.padEnd(15))}${s.cfg.semgrepConfigs.join(', ')}`);
  console.log(`  ${c.gray('Min. severity'.padEnd(15))}${s.cfg.minSeverity}`);
  console.log(`  ${c.gray('Network'.padEnd(15))}${s.cfg.offline ? 'offline' : 'online'}`);
  if (s.cfg.offline) {
    console.log(c.yellow('\n  Only gitleaks will run. Switch to online in Settings for the dependency audit and code checks.'));
  }
  console.log(c.gray('  You can change these any time in Settings.\n'));
  if (fromWorkspaceScan(s)) {
    console.log(`The workspace scan already checked this project's dependencies: ${summary(s.result.findings)}.`);
    console.log(c.gray('A scan here also looks for secrets (gitleaks) and code issues (semgrep).\n'));
  }
  const scan = await select(fromWorkspaceScan(s) ? 'Scan the project fully now?' : 'Run your first scan now?', fromWorkspaceScan(s) ? [
    { label: 'Not now: use the workspace results (dependencies only) and go to the menu', value: false },
    { label: 'Full scan now (adds secrets and code checks)', value: true },
  ] : [
    { label: 'Scan now', value: true },
    { label: 'Later, go to the menu', value: false },
  ]);
  if (scan) await scanScreen(s);
}

async function doctorScreen(s) {
  for (;;) {
    header(s);
    console.log(c.bold('Installed tools\n'));
    console.log(`  ${c.green('✔')} ${'node'.padEnd(9)} ${process.version}`);
    const missing = [];
    for (const t of TOOLS.filter((x) => !x.onlyFor || x.onlyFor === s.pm)) {
      const version = toolVersion(t.cmd);
      if (version) {
        console.log(`  ${c.green('✔')} ${t.cmd.padEnd(9)} ${version}  ${c.gray(t.why)}`);
      } else {
        missing.push(t);
        console.log(`  ${c.red('✖')} ${t.cmd.padEnd(9)} ${c.gray(t.why)}`);
        console.log(`    ${c.gray('install:')} ${installCommand(t) ? installCommand(t).flat().join(' ') : t.hint}`);
      }
    }
    if (!s.pm) console.log(c.yellow('\n  ⚠ No lockfile: the dependency audit needs one (npm install --package-lock-only --ignore-scripts, or yarn install).'));
    else if (!['npm', 'yarn'].includes(s.pm)) console.log(c.yellow(`\n  ⚠ ${s.pm === 'pnpm' ? 'pnpm' : 'Yarn 2+'} lockfiles are not supported yet, so dependencies are not checked.`));
    console.log();
    const installable = missing.filter((t) => installCommand(t));
    const pick = await select('Install a missing tool?', [
      ...installable.map((t) => ({ label: `Install ${t.cmd}  ${c.gray(`(${installCommand(t).flat().join(' ')})`)}`, value: t })),
      { label: 'Back', value: null },
    ]);
    if (!pick) return;
    console.log(c.gray(`\n$ ${installCommand(pick).flat().join(' ')}`));
    const ok = installTool(pick);
    console.log(ok ? c.green(`\n✔ ${pick.cmd} installed.`) : c.red(`\n✖ ${pick.cmd} is still not available.`));
    await pause();
  }
}

/** The fix branch checked out now (saved by Gnawky, or a fix/upgrade-… branch), else null. */
function fixBranchHere(s) {
  return fixBranchFor(s.dir);
}

const smokeLaterLabel = (fb) => `Smoke test the fix on ${fb.branch} in the browser${fb.smoke ? ` (last: ${fb.smoke.result})` : ''}`;

async function smokeLaterScreen(s) {
  const fb = fixBranchHere(s);
  if (!fb) return;
  const report = reportFromFixBranch(fb);
  await smokeScreen(s, report);
  if (report.smoke) {
    header(s);
    printSmokeResult(s, report.smoke);
    await pause();
  }
}

const SCREENS = {
  smokeLater: smokeLaterScreen, restoreStash: restoreStashScreen,
  scan: scanScreen, view: viewScreen, review: (s) => reviewScreen(s), reviewClaude: (s) => reviewScreen(s, { claudeOrder: true }),
  claude: (s) => claudeScreen(s, null), triage: triageScreen, audit: auditScreen,
  ignored: ignoredScreen, report: reportScreen, settings: settingsScreen, doctor: doctorScreen,
  findings: findingsMenu, ai: aiMenu,
};

/**
 * A submenu that runs the chosen screen and comes back to itself (cursor on the
 * same item) until q/Esc or "Back". `build` is called on every pass so counts and
 * disabled states follow what the screens changed.
 */
async function submenu(s, build) {
  let last = null;
  for (;;) {
    const { title, note, options } = build();
    header(s);
    if (note) console.log(c.yellow(`${note}\n`));
    const initial = Math.max(0, options.findIndex((o) => o.value === last));
    const choice = await select(title, options, { initial, footer: [{ label: '← Back', value: 'back' }] });
    if (choice === null || choice === 'back') return;
    last = choice;
    await SCREENS[choice](s);
  }
}

function findingsMenu(s) {
  return submenu(s, () => {
    const n = s.result?.findings.length ?? 0;
    const ignored = safeIgnores(s.dir).length;
    const hasTriage = n > 0 && s.result.findings.some((f) => s.triage.entries[f.fingerprint]);
    return {
      title: `Findings (${n} open${ignored ? `, ${ignored} ignored` : ''})`,
      note: s.result ? null : 'No scan yet. Run a scan from the main menu to see findings.',
      options: [
        // Once Claude has triaged, its order comes first: fix now, then the rest, likely false positives last.
        ...(hasTriage ? [{ label: `Review & fix in Claude's order (${n})`, value: 'reviewClaude' }] : []),
        { label: `Review & fix${hasTriage ? ' in the usual order (production first)' : ''}${n ? ` (${n})` : ''}`, value: 'review', disabled: !n },
        { label: 'Browse findings', value: 'view', disabled: !s.result },
        { label: `Ignored findings${ignored ? ` (${ignored})` : ''}`, value: 'ignored' },
      ],
    };
  });
}

function aiMenu(s) {
  return submenu(s, () => {
    const n = s.result?.findings.length ?? 0;
    const blocked = s.cfg.offline ? 'Offline mode is on, so the AI tools are turned off (change it in Settings).'
      : !isAvailable('claude') ? 'Claude Code is not installed. Install it with: npm install -g @anthropic-ai/claude-code'
      : null;
    const note = blocked ?? (!s.result ? 'No scan yet. Run a scan from the main menu first.'
      : IS_WIN ? 'Triage is not supported on Windows yet.' : null);
    return {
      title: 'AI tools (Claude Code)',
      note,
      options: [
        { label: `Triage findings${triaged(s)}`, value: 'triage', disabled: !!blocked || !n || IS_WIN },
        { label: 'Run a full security audit', value: 'audit', disabled: !!blocked || !s.result },
        { label: 'Ask Claude for help', value: 'claude', disabled: !!blocked || !s.result },
      ],
    };
  });
}

// ------------------------------------------------------------------ main loop

/**
 * Opened from the workspace: its scan already checked this project's dependencies. Use it when the
 * project has no scan of its own (or only an older copy of a workspace scan), so it isn't scanned
 * twice. A project scan of its own (with secrets and code checks) is kept.
 */
function adoptWorkspaceScan(s, seed) {
  if (!seed?.findings) return;
  if (s.result && (s.result.source !== 'workspace' || s.result.date >= seed.date)) return;
  const ignored = new Set(safeIgnores(s.dir).map((i) => i.fingerprint));
  s.result = {
    target: s.dir,
    date: seed.date,
    minSeverity: s.cfg.minSeverity,
    offline: Boolean(s.cfg.offline),
    tools: seed.tools ?? [],
    ignoredCount: (seed.ignoredCount ?? 0) + seed.findings.filter((f) => ignored.has(f.fingerprint)).length,
    findings: filterFindings(s.dir, s.cfg, seed.findings),
    source: 'workspace',
  };
  writeReports(s.dir, s.result);
}

const fromWorkspaceScan = (s) => s.result?.source === 'workspace';

/**
 * fromWorkspace: opened from the workspace app, so leaving returns there instead of quitting.
 * seed: the workspace scan's results for this project ({ date, findings, tools }).
 * openFindings: start in the Findings menu (Review & fix) instead of the main menu.
 */
export async function startApp(dir, { offline = false, fromWorkspace = false, seed = null, openFindings = false } = {}) {
  // A folder that holds several projects (and isn't one itself) opens the workspace app.
  const { isWorkspaceRoot } = await import('./workspace.js');
  if (!fromWorkspace && isWorkspaceRoot(dir)) {
    const { startWorkspaceApp } = await import('./workspace-app.js');
    return startWorkspaceApp(dir, { offline });
  }
  const s = {
    dir, flags: { offline }, fromWorkspace, cfg: loadConfig(dir), result: loadLastScan(dir), triage: loadTriage(dir), pkg: readPkg(dir), pm: packageManager(dir), stale: false,
  };
  // A block added by an older Gnawky gets the current shell functions (it's Gnawky's own marked block).
  try { refreshHook(); } catch { /* unreadable or read-only startup file: keep the old block */ }
  adoptWorkspaceScan(s, seed);
  try {
    if (!s.pkg) {
      header(s);
      console.log(c.yellow('There is no package.json in this folder.'));
      console.log('Gnawky is meant to be started inside the Node.js project you want to scan.\n');
      if (!(await confirm('Continue anyway?'))) return;
    }
    if (!configExists(dir)) await setupScreen(s, { firstRun: true });
    // Opened from the workspace to fix: go straight to the findings (Review & fix first).
    // Back from there lands on the project menu, and back again returns to the workspace.
    if (openFindings && s.result?.findings.length) await findingsMenu(s);
    for (;;) {
      const n = s.result?.findings.length ?? 0;
      const ignored = safeIgnores(dir).length;
      const options = [
        { label: fromWorkspaceScan(s) ? 'Full scan (adds secrets and code checks to the workspace results)' : s.result ? 'Scan again' : 'Run security scan', value: 'scan' },
        { label: `Findings${s.result ? ` (${n})` : ''}`, value: 'findings', disabled: !s.result && !ignored },
        { label: 'AI tools', value: 'ai' },
        { label: 'View report', value: 'report', disabled: !s.result },
        { label: 'Settings', value: 'settings' },
        { label: 'Tools & scanners', value: 'doctor' },
        ...(fixBranchHere(s) ? [{ label: smokeLaterLabel(fixBranchHere(s)), value: 'smokeLater', disabled: s.cfg.offline }] : []),
        ...(gnawkyStash(dir) ? [{ label: 'Restore your changes stashed before the fix (git stash pop)', value: 'restoreStash' }] : []),
      ];
      const footer = [{ label: fromWorkspace ? '← Back to workspace' : 'Quit', value: 'quit' }];
      // The menu takes its options plus a title, a blank line, the footer, a help line and the cursor line.
      header(s, { logo: true, below: options.length + 5 });
      const choice = await select('What would you like to do?', options, { footer });
      if (choice === null || choice === 'quit') break;
      await SCREENS[choice](s);
    }
  } catch (e) {
    if (e.code !== 'ABORT_ERR') throw e;
  }
  if (fromWorkspace) return;
  clear();
  console.log('Gnawky closed. Reports are in .gnawky/');
}

