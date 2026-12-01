const express = require('express');
const multer = require('multer');
const net = require('net');
const FileScan = require('../models/FileScan');
const IpReport = require('../models/IpReport');
const { analyzeBuffer } = require('../utils/staticAnalyzer');
const { lookupHashVirusTotal, lookupIpReputation } = require('../utils/threatIntel');

const router = express.Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 }
});

router.post('/file', upload.single('sample'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    const staticData = analyzeBuffer(req.file.buffer, req.file.originalname);
    const vtStats = await lookupHashVirusTotal(staticData.sha256);

    let verdict = 'Clean';
    if (vtStats.malicious >= 3 || staticData.suspiciousStrings.length >= 2) {
      verdict = 'Malicious';
    } else if (
      vtStats.malicious > 0 ||
      staticData.extensionMismatch ||
      staticData.entropy > 7.2 ||
      staticData.suspiciousStrings.length === 1
    ) {
      verdict = 'Suspicious';
    }

    const report = await FileScan.create({
      ...staticData,
      vtStats,
      verdict
    });

    res.json(report);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'File analysis failed' });
  }
});

router.post('/ip', async (req, res) => {
  try {
    const { ipAddress, analystNote = '' } = req.body;
    if (!ipAddress || net.isIP(ipAddress.trim()) === 0) {
      return res.status(400).json({ error: 'Invalid IPv4 or IPv6 address' });
    }

    const cleanIp = ipAddress.trim();
    const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const cached = await IpReport.findOne({ ipAddress: cleanIp, checkedAt: { $gte: oneDayAgo } });

    if (cached && !analystNote) {
      return res.json({ ...cached.toObject(), fromCache: true });
    }

    const intel = await lookupIpReputation(cleanIp);

    let verdict = 'Safe';
    if (intel.abuseConfidenceScore >= 50 || intel.vtMaliciousCount >= 3 || intel.isTor) {
      verdict = 'High Risk';
    } else if (intel.abuseConfidenceScore >= 15 || intel.vtMaliciousCount >= 1) {
      verdict = 'Suspicious';
    }

    const report = await IpReport.create({
      ipAddress: cleanIp,
      ...intel,
      verdict,
      analystNote
    });

    res.json(report);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'IP lookup failed' });
  }
});

router.get('/history', async (req, res) => {
  try {
    const [files, ips] = await Promise.all([
      FileScan.find().sort({ scannedAt: -1 }).limit(15),
      IpReport.find().sort({ checkedAt: -1 }).limit(15)
    ]);
    res.json({ files, ips });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load history' });
  }
});

module.exports = router;
