#!/usr/bin/env node
// Minimal revr encrypted API client for the RE405BE Web UI.
// Usage: RE_HOST=192.168.50.119 node tools/shell/revr.js \
//   '/admin/vpnconn?form=config' '{"operation":"disconnect",...}'
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const host = process.env.RE_HOST || '192.168.50.119';
const stateFile = process.env.RE_STATE || path.join(__dirname, 'state.json');
const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const base = process.env.RE_BASE_URL || `http://${host}/cgi-bin/luci/;stok=`;

function serialize(fields) {
  return Object.entries(fields)
    .filter(([, value]) => value !== undefined && value !== null)
    .flatMap(([key, value]) => (Array.isArray(value) ? value : [value])
      .map((item) => `${encodeURIComponent(key)}=${encodeURIComponent(
        typeof item === 'object' ? JSON.stringify(item) : item,
      )}`))
    .join('&');
}

function encrypt(plain) {
  const cipher = crypto.createCipheriv('aes-128-cbc', state.key, state.iv);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]).toString('base64');
  const digest = crypto.createHash('sha256').update(data).digest('hex');
  const raw = `h=${digest}&s=${Number(state.seq) + data.length}`;
  const hmacKey = `k=${state.key}&i=${state.iv}`;
  let sign = '';
  for (let offset = 0; offset < raw.length; offset += 53) {
    sign += crypto.createHmac('sha256', hmacKey).update(raw.slice(offset, offset + 53)).digest('hex');
  }
  return { sign, data };
}

function decrypt(encoded) {
  const decipher = crypto.createDecipheriv('aes-128-cbc', state.key, state.iv);
  return Buffer.concat([
    decipher.update(Buffer.from(encoded, 'base64')),
    decipher.final(),
  ]).toString('utf8');
}

async function main() {
  const [apiPath, jsonFields = '{}', operation] = process.argv.slice(2);
  if (!apiPath) {
    throw new Error('usage: node revr.js <path> [json-fields] [operation]');
  }
  const fields = { ...JSON.parse(jsonFields) };
  if (operation) fields.operation = operation;
  const { sign, data } = encrypt(serialize(fields));
  const response = await fetch(base + state.tok + apiPath, {
    method: 'POST',
    headers: {
      Referer: `http://${host}/webpages/index.html`,
      Accept: 'application/json, text/plain, */*',
      'Content-Type': 'application/x-www-form-urlencoded',
      Cookie: 'sysauth=' + state.cookie
    },
    body: new URLSearchParams({ sign, data }).toString(),
  });
  const text = await response.text();
  const output = { status: response.status, raw: text };
  try {
    const json = JSON.parse(text);
    output.json = json;
    if (typeof json.data === 'string') {
      try { output.decrypted = decrypt(json.data); } catch (error) {
        output.decryptError = String(error);
      }
    }
  } catch {
    // Some endpoints return plain text; preserve it in raw.
  }
  console.log(JSON.stringify(output, null, 2));
  if (!response.ok) process.exitCode = 1;
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
