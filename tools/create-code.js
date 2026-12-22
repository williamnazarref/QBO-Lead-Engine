'use strict';
// Usage:
//   node tools/create-code.js --label "William" --days 30     create a code (days 0 = never expires)
//   node tools/create-code.js --list                          list codes
//   node tools/create-code.js --revoke <id>                   disable a code
const { hashCode, loadCodes, saveCodes, crypto } = require('../lib');
const arg = k => { const i = process.argv.indexOf('--' + k); return i < 0 ? null : (process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : true); };
const list = loadCodes();

if (arg('list')) {
  list.forEach(c => console.log(`${c.id}  ${(c.label || '').padEnd(18)} ${c.revoked ? 'REVOKED' : c.expiresAt ? 'expires ' + c.expiresAt : 'no expiry'}`));
  if (!list.length) console.log('No codes yet.');
} else if (arg('revoke')) {
  const c = list.find(x => x.id === arg('revoke'));
  if (!c) { console.error('No code with that id.'); process.exit(1); }
  c.revoked = true; saveCodes(list); console.log('Revoked', c.id);
} else {
  const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';          // no 0/O/1/I
  const raw = Array.from({ length: 8 }, () => ALPHA[crypto.randomInt(ALPHA.length)]).join('');
  const days = arg('days') === null ? 30 : +arg('days');
  const entry = { id: crypto.randomUUID(), label: typeof arg('label') === 'string' ? arg('label') : 'Guest', hash: hashCode(raw), createdAt: new Date().toISOString(), expiresAt: days > 0 ? new Date(Date.now() + days * 864e5).toISOString() : null };
  list.push(entry); saveCodes(list);
  console.log(`\nAccess code: ${raw.slice(0, 4)}-${raw.slice(4)}\nFor: ${entry.label}\nExpires: ${entry.expiresAt || 'never'}\nId: ${entry.id}\n\nShare it now. Only a hash is stored, so it can’t be shown again.\n`);
}
