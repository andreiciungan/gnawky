// Adds or removes Gnawky's git hooks, each as a marked block in the project's hook script:
// - pre-commit runs `gnawky pre-commit` (src/precommit.js): blocks commits adding new high/critical findings
// - pre-push runs `gnawky pre-push` (src/prepush.js): warns about critical/high findings that ship to production
// Where the script lives:
// - husky 5+ (core.hooksPath .husky or .husky/_): .husky/<hook>, committed, so the whole team gets it
// - husky 1-4 ("husky": { "hooks": … } in package.json or .huskyrc[.json]): a command in that config,
//   chained before the existing one, so the team gets it when the config is committed
// - another core.hooksPath (like .githooks): <that folder>/<hook>, shared if committed
// - otherwise .git/hooks/<hook>: this clone only
// lefthook rewrites the scripts it manages, so for lefthook the user gets a snippet instead,
// and so do husky 1-4 projects configured in a JS or YAML file, which Gnawky doesn't edit.

import fs from 'node:fs';
import path from 'node:path';
import { run } from './scanners.js';

// Teammates without gnawky (or a GUI git client without it on PATH) commit and push as before.
// pre-push gets </dev/null: git passes the pushed refs on stdin, and a later part of the
// script (git-lfs, for one) may need to read them.
const HOOKS = {
  'pre-commit': {
    start: '# >>> gnawky dependency check >>>',
    end: '# <<< gnawky dependency check <<<',
    body: `# Blocks commits that add dependencies with new high or critical advisories. Skip once: git commit --no-verify
if command -v gnawky >/dev/null 2>&1; then gnawky pre-commit || exit 1; fi`,
    // husky 1-4 run each hook's command with sh -c; `exit 1` stops whatever is chained after it.
    husky4: 'if command -v gnawky >/dev/null 2>&1; then gnawky pre-commit || exit 1; fi',
    lefthook: `pre-commit:
  commands:
    gnawky:
      glob: "{package.json,package-lock.json,npm-shrinkwrap.json,yarn.lock}"
      run: command -v gnawky >/dev/null 2>&1 && gnawky pre-commit || true`,
  },
  'pre-push': {
    start: '# >>> gnawky production check >>>',
    end: '# <<< gnawky production check <<<',
    body: `# Warns about critical/high advisories in dependencies that ship to production. Never blocks the push.
if command -v gnawky >/dev/null 2>&1; then gnawky pre-push </dev/null || true; fi`,
    husky4: 'if command -v gnawky >/dev/null 2>&1; then gnawky pre-push </dev/null || true; fi',
    lefthook: `pre-push:
  commands:
    gnawky:
      run: command -v gnawky >/dev/null 2>&1 && gnawky pre-push </dev/null || true`,
  },
};

export const HOOK_NAMES = Object.keys(HOOKS);
export const blockFor = (hook) => `${HOOKS[hook].start}\n${HOOKS[hook].body}\n${HOOKS[hook].end}`;
export const lefthookSnippet = (hook) => HOOKS[hook].lefthook;
export const husky4Command = (hook) => HOOKS[hook].husky4;
/** The husky 1-4 config lines to add by hand (JS or YAML config files). */
export const husky4Snippet = (hook) => `"hooks": {\n  "${hook}": "${HOOKS[hook].husky4.replace(/"/g, '\\"')}; <your existing command, if any>"\n}`;
// Kept for existing callers: the pre-commit versions.
export const BLOCK = blockFor('pre-commit');
export const LEFTHOOK_SNIPPET = lefthookSnippet('pre-commit');

const LEFTHOOK_FILES = ['lefthook.yml', '.lefthook.yml', 'lefthook.yaml', '.lefthook.yaml', 'lefthook.toml', 'lefthook.json'];
const git = (args, cwd) => run('git', args, { cwd, timeoutMs: 15000 });

/**
 * Where the hook goes: { hook, kind: 'husky' | 'custom' | 'local' | 'lefthook', file, shared, root },
 * or null outside a git repository.
 */
export function hookTarget(dir, hook = 'pre-commit') {
  const top = git(['rev-parse', '--show-toplevel'], dir);
  if (top.status !== 0) return null;
  const root = top.stdout.trim();
  if (LEFTHOOK_FILES.some((f) => fs.existsSync(path.join(root, f)))) return { hook, kind: 'lefthook', file: null, shared: true, root };
  const hooksPath = git(['config', '--get', 'core.hooksPath'], root).stdout.trim();
  if (/^\.husky(\/_)?\/?$/.test(hooksPath)) return { hook, kind: 'husky', file: path.join(root, '.husky', hook), shared: true, root };
  // husky 1-4 install their own scripts in .git/hooks and leave core.hooksPath alone.
  const legacy = hooksPath ? null : husky4Config(dir, root);
  if (legacy) return { hook, kind: 'husky4', file: legacy.editable ? legacy.file : null, config: legacy.file, shared: true, root };
  if (hooksPath) {
    const abs = path.resolve(root, hooksPath);
    return { hook, kind: 'custom', file: path.join(abs, hook), shared: abs.startsWith(root + path.sep) && !abs.includes(`${path.sep}.git${path.sep}`), root };
  }
  const hooks = git(['rev-parse', '--git-path', 'hooks'], root).stdout.trim();
  return { hook, kind: 'local', file: path.join(path.resolve(root, hooks), hook), shared: false, root };
}

const read = (file) => {
  try { return fs.readFileSync(file, 'utf8'); } catch { return null; }
};

// cosmiconfig's search order, as used by husky 1-4.
const HUSKY4_FILES = ['.huskyrc', '.huskyrc.json', '.huskyrc.yaml', '.huskyrc.yml', '.huskyrc.js', '.huskyrc.cjs', 'husky.config.js', 'husky.config.cjs'];

const parseJson = (text) => {
  try { const v = JSON.parse(text); return v && typeof v === 'object' && !Array.isArray(v) ? v : null; } catch { return null; }
};

/**
 * The husky 1-4 config for the project in `dir` (searched from dir up to the repository root):
 * { file, editable } — editable for package.json and JSON .huskyrc files, not for JS or YAML.
 */
function husky4Config(dir, root) {
  for (let d = path.resolve(dir); ; d = path.dirname(d)) {
    const pkg = parseJson(read(path.join(d, 'package.json')) ?? '');
    if (pkg?.husky && typeof pkg.husky === 'object') return { file: path.join(d, 'package.json'), editable: true };
    for (const name of HUSKY4_FILES) {
      const file = path.join(d, name);
      const text = read(file);
      if (text !== null) return { file, editable: /^\.huskyrc(\.json)?$/.test(name) && parseJson(text) !== null };
    }
    if (d === root || !d.startsWith(root) || d === path.dirname(d)) return null;
  }
}

/** Reads a husky 1-4 JSON config: { hooks (the object holding the hook commands), write() }. */
function husky4Json(file) {
  const text = read(file);
  const data = parseJson(text ?? '');
  if (!data) throw new Error(`can't read ${file} as JSON`);
  const indent = /^[ \t]+(?=")/m.exec(text)?.[0] ?? '  ';
  const inPkg = path.basename(file) === 'package.json';
  const conf = inPkg ? (data.husky ??= {}) : data;
  conf.hooks ??= {};
  const write = () => fs.writeFileSync(file, `${JSON.stringify(data, null, indent)}${text.endsWith('\n') ? '\n' : ''}`);
  return { hooks: conf.hooks, write };
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const blockPattern = (hook) => new RegExp(`${esc(HOOKS[hook].start)}[\\s\\S]*?${esc(HOOKS[hook].end)}\\n?`);
const hookOf = (t) => t?.hook ?? 'pre-commit';

export function isHookInstalled(t) {
  if (!t?.file) return false;
  const hook = hookOf(t);
  if (t.kind === 'husky4') {
    const data = parseJson(read(t.file) ?? '');
    const hooks = path.basename(t.file) === 'package.json' ? data?.husky?.hooks : data?.hooks;
    return typeof hooks?.[hook] === 'string' && hooks[hook].includes(HOOKS[hook].husky4);
  }
  return (read(t.file) ?? '').includes(HOOKS[hook].start);
}

/**
 * Adds the block near the top of the script (after a shebang), so an earlier `exit` in an
 * existing hook can't skip it. Creates the script if there is none.
 */
export function installHook(t) {
  if (!t?.file) throw new Error(`no ${hookOf(t)} script to write to`);
  if (t.kind === 'husky4') return installHusky4(t);
  const block = blockFor(hookOf(t));
  const existing = read(t.file);
  let text;
  if (existing === null) {
    // husky 9 scripts are plain commands; git's own hooks need a shebang.
    text = t.kind === 'husky' ? `${block}\n` : `#!/bin/sh\n${block}\n`;
  } else {
    const clean = existing.replace(blockPattern(hookOf(t)), '');
    const nl = clean.indexOf('\n');
    text = clean.startsWith('#!')
      ? `${clean.slice(0, nl + 1)}${block}\n${clean.slice(nl + 1)}`
      : `${block}\n${clean}`;
  }
  fs.mkdirSync(path.dirname(t.file), { recursive: true });
  fs.writeFileSync(t.file, text);
  fs.chmodSync(t.file, 0o755);
  return t.file;
}

/** Removes the block; deletes the script when nothing else is left in it. */
export function uninstallHook(t) {
  if (t?.kind === 'husky4') return uninstallHusky4(t);
  const existing = t?.file ? read(t.file) : null;
  if (existing === null || !existing.includes(HOOKS[hookOf(t)].start)) return false;
  const rest = existing.replace(blockPattern(hookOf(t)), '');
  if (!rest.replace(/^#!.*\n?/, '').trim()) fs.rmSync(t.file);
  else fs.writeFileSync(t.file, rest);
  return true;
}

// husky 1-4: Gnawky's command goes first, joined with `; ` (not `&&`), so an `||` in the existing
// command can't swallow a blocked commit. Removing takes out exactly that prefix again.
const husky4Strip = (value, cmd) => {
  if (value === cmd) return '';
  return value.split(`${cmd}; `).join('').trim();
};

function installHusky4(t) {
  const hook = hookOf(t);
  const cmd = HOOKS[hook].husky4;
  const { hooks, write } = husky4Json(t.file);
  const rest = typeof hooks[hook] === 'string' ? husky4Strip(hooks[hook], cmd) : '';
  hooks[hook] = rest ? `${cmd}; ${rest}` : cmd;
  write();
  return t.file;
}

function uninstallHusky4(t) {
  if (!t?.file || !isHookInstalled(t)) return false;
  const hook = hookOf(t);
  const { hooks, write } = husky4Json(t.file);
  const rest = husky4Strip(hooks[hook], HOOKS[hook].husky4);
  if (rest) hooks[hook] = rest;
  else delete hooks[hook];
  write();
  return true;
}
