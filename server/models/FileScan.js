const mongoose = require('mongoose');

const fileScanSchema = new mongoose.Schema({
  fileName: { type: String, required: true },
  fileSize: { type: Number, required: true },
  md5: { type: String, required: true },
  sha1: { type: String, required: true },
  sha256: { type: String, required: true, index: true },
  magicBytes: { type: String },
  detectedType: { type: String },
  extensionMismatch: { type: Boolean, default: false },
  entropy: { type: Number },
  extractedIps: [String],
  extractedUrls: [String],
  suspiciousStrings: [String],
  vtStats: {
    malicious: { type: Number, default: 0 },
    suspicious: { type: Number, default: 0 },
    harmless: { type: Number, default: 0 },
    undetected: { type: Number, default: 0 },
    knownInVt: { type: Boolean, default: false }
  },
  verdict: { type: String, enum: ['Clean', 'Suspicious', 'Malicious'], default: 'Clean' },
  scannedAt: { type: Date, default: Date.now }
});

module.exports = mongoose.model('FileScan', fileScanSchema);
