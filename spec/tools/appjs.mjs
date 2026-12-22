// Loads Prodify's own format, merge and encryption code straight out of src/app.js, so the fixtures are made
// (and checked) by the desktop app's real code, not a copy that could drift from it.
//
// app.js keeps one statement per top-level line; a statement that runs over several lines continues on lines that
// start with a space. So a definition is the top-level line that declares the name plus the indented lines after it.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const APP = fileURLToPath(new URL('../../src/app.js', import.meta.url));

// Everything the fixtures need, in an order where each one only uses names defined before it (or at call time).
const NAMES = [
  'pad', 'iso', 'pd',
  // tasks, events, birthdays, moods
  'TRE', 'SRE', 'parseTasks', 'taskMd', 'putTasks', 'repNext',
  'ETM', 'WKD', 'repStr', 'events', 'putEvents',
  'bdays', 'bdWrite', 'moodsRead', 'moodsWrite',
  // notes (front matter), lists, projects, habits
  'LISTP', 'unq', 'parseFM', 'catName', 'readNote', 'yv', 'writeNote',
  'LDEF', 'listKey', 'getList', 'putList',
  'parseP', 'putP', 'HLINK', 'parseH', 'putH',
  // merge
  'lcsMap', 'merge3',
  // account and encryption
  'ACCK', 'u8b64', 'isEncT', 'aesKey', 'kdf', 'sealB', 'openB', 'encText', 'decText', 'encBytes', 'decBytes',
  'accParse', 'accText', 'recNorm', 'randB64', 'accSeal', 'keyId', 'accKey', 'nameHash', 'cloudId', 'cloudPwV',
];

const isTop = l => l.length && !/^[\s]/.test(l);
const startsDecl = l => /^(?:async\s+)?function\s|^const\s|^let\s/.test(l);

export function extract(src, name) {
  const lines = src.split('\n');
  const decl = new RegExp(`^(?:async\\s+)?function\\s+${name}\\s*\\(|^(?:const|let)\\s+(?:[^;]*?[,\\s])?${name}\\s*=`);
  for (let i = 0; i < lines.length; i++) {
    if (!isTop(lines[i]) || !startsDecl(lines[i]) || !decl.test(lines[i])) continue;
    let j = i + 1;
    while (j < lines.length && lines[j].length && /^\s/.test(lines[j])) j++;
    return lines.slice(i, j).join('\n');
  }
  throw new Error(`app.js: no top-level definition of ${name}`);
}

export function loadApp({ today = '2026-01-01' } = {}) {
  const src = readFileSync(APP, 'utf8');
  const blocks = [];
  for (const n of NAMES) {
    const b = extract(src, n);
    if (!blocks.includes(b)) blocks.push(b);
  }
  const ctx = vm.createContext({
    crypto: globalThis.crypto, TextEncoder, TextDecoder, btoa, atob, Uint8Array, Int32Array,
    console, JSON, Math, Date, RegExp, Promise, Object, Array, String, Number, Set, Map,
  });
  const prelude = `
    var FS = {};
    const TD = () => ${JSON.stringify(today)};
    const shareSoon = () => {};
    let ACCT = null, DK = null, DKRAW = null, NHK = null;
`;
  // (ACCK's line also defines CENC and CMAG, and u8b64's line defines b64u8.)
  const body = blocks.join('\n');
  const tail = `
    globalThis.__app = {
      get FS() { return FS }, set FS(v) { FS = v },
      setKey: async raw => { DKRAW = raw; DK = await aesKey(raw); NHK = null },
      setAccount: a => { ACCT = a },
      ${NAMES.filter(n => !['ACCK'].includes(n)).join(', ')}, ACCK, CENC, CMAG, b64u8,
    };`;
  vm.runInContext(prelude + '\n' + body + '\n' + tail, ctx, { filename: 'app.js (extracted)' });
  return ctx.__app;
}
