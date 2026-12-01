const axios = require('axios');

async function lookupHashVirusTotal(sha256) {
  const apiKey = process.env.VT_API_KEY;
  if (!apiKey) return { knownInVt: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0 };

  try {
    const res = await axios.get(`https://www.virustotal.com/api/v3/files/${sha256}`, {
      headers: { 'x-apikey': apiKey },
      timeout: 8000
    });
    const stats = res.data?.data?.attributes?.last_analysis_stats || {};
    return {
      knownInVt: true,
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
      undetected: stats.undetected || 0
    };
  } catch (err) {
    return { knownInVt: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0 };
  }
}

async function lookupIpReputation(ipAddress) {
  let abuseData = {
    abuseConfidenceScore: 0,
    totalReports: 0,
    countryCode: 'Unknown',
    isp: 'Unknown',
    domain: '',
    usageType: 'Unknown',
    isTor: false
  };
  let vtMaliciousCount = 0;

  if (process.env.ABUSEIPDB_API_KEY) {
    try {
      const abuseRes = await axios.get('https://api.abuseipdb.com/api/v2/check', {
        params: { ipAddress, maxAgeInDays: 90 },
        headers: {
          Key: process.env.ABUSEIPDB_API_KEY,
          Accept: 'application/json'
        },
        timeout: 8000
      });
      const d = abuseRes.data?.data;
      if (d) {
        abuseData = {
          abuseConfidenceScore: d.abuseConfidenceScore || 0,
          totalReports: d.totalReports || 0,
          countryCode: d.countryCode || 'Unknown',
          isp: d.isp || 'Unknown',
          domain: d.domain || '',
          usageType: d.usageType || 'Unknown',
          isTor: Boolean(d.isTor)
        };
      }
    } catch (err) {
      console.error('AbuseIPDB lookup failed:', err.message);
    }
  }

  if (process.env.VT_API_KEY) {
    try {
      const vtRes = await axios.get(`https://www.virustotal.com/api/v3/ip_addresses/${ipAddress}`, {
        headers: { 'x-apikey': process.env.VT_API_KEY },
        timeout: 8000
      });
      vtMaliciousCount = vtRes.data?.data?.attributes?.last_analysis_stats?.malicious || 0;
    } catch (err) {
      console.error('VT IP lookup failed:', err.message);
    }
  }

  return { ...abuseData, vtMaliciousCount };
}

module.exports = { lookupHashVirusTotal, lookupIpReputation };
