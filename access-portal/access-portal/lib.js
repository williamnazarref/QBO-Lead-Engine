'use strict';
// Shared helpers: secret key, code normalizing/hashing, and the code store.
// To use a real database, replace loadCodes() and saveCodes() only.
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const DATA = path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true });

const secretFile = path.join(DATA, 'secret.key');
function getSecret() {
  if (process.env.APP_SECRET) return process.env.APP_SECRET;
  if (!fs.existsSync(secretFile)) fs.writeFileSync(secretFile, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
  return fs.readFileSync(secretFile, 'utf8').trim();
}
const SECRET = getSecret();

// Case-insensitive, ignores spaces and dashes: "abcd efgh" === "ABCD-EFGH".
const normalize = raw => String(raw == null ? '' : raw).replace(/[\s-]+/g, '').toUpperCase();
const FORMAT = /^[A-Z0-9]{8}$/;
const hmac = (label, s) => crypto.createHmac('sha256', SECRET).update(label + ':' + s).digest();
const hashCode = n => hmac('code', n).toString('hex');

const codesFile = path.join(DATA, 'codes.json');
const loadCodes = () => { try { return JSON.parse(fs.readFileSync(codesFile, 'utf8')); } catch { return []; } };
const saveCodes = list => fs.writeFileSync(codesFile, JSON.stringify(list, null, 2), { mode: 0o600 });

module.exports = { normalize, FORMAT, hmac, hashCode, loadCodes, saveCodes, crypto };
