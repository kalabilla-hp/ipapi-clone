#!/usr/bin/env node
/*
 * rdnsz_query.js - zero-dependency reader for the ipapi.is .rdnsz format.
 *
 * Usage:
 *   node tools/rdnsz_query.js <file.rdnsz> --stats
 *   node tools/rdnsz_query.js <file.rdnsz> --lookup 100.34.2.29
 *   node tools/rdnsz_query.js <file.rdnsz> --dump | head
 *
 * Requires Node.js 22+ (built-in zlib.zstdDecompressSync) or the `zstd` CLI.
 * Format: magic "RDNSZ\x01", blocks of 64K records:
 *   uint32 LE raw_len | uint32 LE compressed_len | zstd frame
 * Each record: varint delta IP | flags | varint hostname length | hostname.
 * flags bits 0-2 status, bit 3 FCrDNS, bits 4-6 IP template kind.
 */
'use strict';
const fs = require('fs');
const zlib = require('zlib');
const { execFileSync } = require('child_process');

const STATUS = ['has_ptr', 'nxdomain', 'timeout', 'servfail', 'noerror_empty', 'net_error', 'refused', 'other'];
const MAGIC = Buffer.from('RDNSZ\x01', 'binary');

function decompress(buf, rawLen) {
  if (typeof zlib.zstdDecompressSync === 'function') {
    return zlib.zstdDecompressSync(buf);
  }
  return execFileSync('zstd', ['-q', '-d', '-c'], { input: buf, maxBuffer: rawLen * 2 + 1024 });
}

function ipStr(ip) {
  return [(ip >>> 24) & 255, (ip >>> 16) & 255, (ip >>> 8) & 255, ip & 255].join('.');
}

function reconstruct(templated, kind, ip) {
  if (!kind || templated.indexOf('\x00') < 0) return templated;
  const a = (ip >>> 24) & 255, b = (ip >>> 16) & 255, c = (ip >>> 8) & 255, d = ip & 255;
  const repl = { 1: `${a}-${b}-${c}-${d}`, 2: `${a}.${b}.${c}.${d}`,
    3: [a, b, c, d].map((x) => x.toString(16).padStart(2, '0').toUpperCase()).join(''),
    4: `${d}.${c}.${b}.${a}` }[kind] || '';
  return templated.replace('\x00', repl);
}

function readUvarint(buf, off) {
  let shift = 0, result = 0n;
  while (true) {
    const b = buf[off++];
    result |= BigInt(b & 0x7f) << BigInt(shift);
    if (!(b & 0x80)) return [Number(result), off];
    shift += 7;
  }
}

function* iterRecords(file) {
  const data = fs.readFileSync(file);
  if (!data.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('not an rdnsz file');
  let pos = MAGIC.length;
  let prev = 0;
  while (pos + 8 <= data.length) {
    const rawLen = data.readUInt32LE(pos);
    const compLen = data.readUInt32LE(pos + 4);
    pos += 8;
    const comp = data.subarray(pos, pos + compLen);
    pos += compLen;
    const raw = decompress(comp, rawLen);
    let off = 0;
    while (off < raw.length) {
      let delta; [delta, off] = readUvarint(raw, off);
      prev = (prev + delta) >>> 0;
      const flags = raw[off++];
      let hlen; [hlen, off] = readUvarint(raw, off);
      const hbuf = raw.subarray(off, off + hlen); off += hlen;
      const status = STATUS[flags & 7];
      const fcrdns = !!(flags & 8);
      const kind = (flags >> 4) & 7;
      const host = hlen ? reconstruct(hbuf.toString('utf8'), kind, prev) : '';
      yield { ip: prev, status, hostname: host, fcrdns };
    }
  }
}

function main() {
  const [file, cmd, arg] = process.argv.slice(2);
  if (!file) {
    console.error('usage: rdnsz_query.js <file.rdnsz> --stats | --lookup <ip> | --dump');
    process.exit(2);
  }
  if (cmd === '--lookup') {
    const parts = (arg || '').split('.').map(Number);
    const want = (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
    for (const r of iterRecords(file)) {
      if (r.ip === want) { console.log(JSON.stringify({ ip: arg, status: r.status, hostname: r.hostname, fcrdns: r.fcrdns })); return; }
    }
    console.log(JSON.stringify({ ip: arg, status: 'not_in_shard' }));
    return;
  }
  const counts = {}; let total = 0, fc = 0, checked = 0;
  for (const r of iterRecords(file)) {
    total++; counts[r.status] = (counts[r.status] || 0) + 1;
    if (r.status === 'has_ptr') { checked++; if (r.fcrdns) fc++; }
    if (cmd === '--dump') console.log(`${ipStr(r.ip)}\t${r.status}\t${r.hostname}\t${r.fcrdns ? 1 : 0}`);
  }
  if (cmd !== '--dump') console.log(JSON.stringify({ total, status_counts: counts, fcrdns_true: fc, fcrdns_checked: checked }, null, 2));
}

if (require.main === module) main();
module.exports = { iterRecords };
