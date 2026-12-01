const crypto = require('crypto');
const path = require('path');

const MAGIC_SIGNATURES = [
  { hex: '4D5A', type: 'Windows Executable (PE/EXE/DLL)', ext: ['.exe', '.dll', '.scr', '.sys'] },
  { hex: '7F454C46', type: 'Linux Executable (ELF)', ext: ['.elf', '.bin', '.so', ''] },
  { hex: '25504446', type: 'PDF Document', ext: ['.pdf'] },
  { hex: '504B0304', type: 'ZIP / DOCX / APK Archive', ext: ['.zip', '.docx', '.xlsx', '.apk', '.jar'] },
  { hex: '89504E47', type: 'PNG Image', ext: ['.png'] },
  { hex: 'FFD8FF', type: 'JPEG Image', ext: ['.jpg', '.jpeg'] },
  { hex: '52617221', type: 'RAR Archive', ext: ['.rar'] }
];

function calculateEntropy(buffer) {
  if (!buffer || buffer.length === 0) return 0;
  const freq = new Array(256).fill(0);
  for (let i = 0; i < buffer.length; i++) freq[buffer[i]]++;
  let entropy = 0;
  const len = buffer.length;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  return Number(entropy.toFixed(3));
}

function analyzeBuffer(buffer, originalName) {
  const md5 = crypto.createHash('md5').update(buffer).digest('hex');
  const sha1 = crypto.createHash('sha1').update(buffer).digest('hex');
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

  const headerHex = buffer.subarray(0, 8).toString('hex').toUpperCase();
  const fileExt = path.extname(originalName).toLowerCase();
  let detectedType = 'Plain Text / Script / Unknown Binary';
  let extensionMismatch = false;

  for (const sig of MAGIC_SIGNATURES) {
    if (headerHex.startsWith(sig.hex)) {
      detectedType = sig.type;
      if (fileExt && !sig.ext.includes(fileExt)) extensionMismatch = true;
      break;
    }
  }

  const entropy = calculateEntropy(buffer);
  const rawText = buffer.toString('latin1');
  const printableMatches = rawText.match(/[ -~]{5,}/g) || [];
  const joinedStrings = printableMatches.join('\n');

  const ipRegex = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
  const extractedIps = [...new Set(joinedStrings.match(ipRegex) || [])]
    .filter((ip) => !ip.startsWith('0.') && !ip.startsWith('127.'))
    .slice(0, 25);

  const urlRegex = /https?:\/\/[^\s"'<>()]+/gi;
  const extractedUrls = [...new Set(joinedStrings.match(urlRegex) || [])].slice(0, 25);

  const indicatorPatterns = [
    /X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*/i,
    /powershell(?:\.exe)?\s+-(?:enc|encodedcommand|w\s+hidden|nop)/i,
    /cmd\.exe\s+\/c/i,
    /CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|ShellExecute/i,
    /eval\s*\(|atob\s*\(|fromCharCode|WScript\.Shell|ActiveXObject/i,
    /\/bin\/(?:sh|bash)\s+-i|nc\s+-e|curl\s+.*\|\s*(?:sh|bash)/i,
    /HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i
  ];

  const suspiciousStrings = [];
  for (const line of printableMatches) {
    if (indicatorPatterns.some((rx) => rx.test(line))) {
      suspiciousStrings.push(line.slice(0, 140));
    }
    if (suspiciousStrings.length >= 20) break;
  }

  return {
    fileName: originalName,
    fileSize: buffer.length,
    md5,
    sha1,
    sha256,
    magicBytes: headerHex,
    detectedType,
    extensionMismatch,
    entropy,
    extractedIps,
    extractedUrls,
    suspiciousStrings
  };
}

module.exports = { analyzeBuffer };
