const mongoose = require('mongoose');

const ipReportSchema = new mongoose.Schema({
  ipAddress: { type: String, required: true, index: true },
  abuseConfidenceScore: { type: Number, default: 0 },
  totalReports: { type: Number, default: 0 },
  countryCode: { type: String },
  isp: { type: String },
  domain: { type: String },
  usageType: { type: String },
  isTor: { type: Boolean, default: false },
  vtMaliciousCount: { type: Number, default: 0 },
  verdict: { type: String, enum: ['Safe', 'Suspicious', 'High Risk'], default: 'Safe' },
  analystNote: { type: String, default: '' },
  checkedAt: { type: Date, default: Date.now }
});

module.exports = mongoose.model('IpReport', ipReportSchema);
