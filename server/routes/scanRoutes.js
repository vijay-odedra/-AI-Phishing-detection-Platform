const express = require('express');
const db = require('../database');
const { authenticateToken, requireAdmin } = require('../auth');

const router = express.Router();

// Helper function to fetch active keywords for analysis
async function getKeywords() {
  return new Promise((resolve, reject) => {
    db.all(`SELECT keyword, risk_score, category FROM keywords`, [], (err, rows) => {
      if (err) reject(err);
      else resolve(rows || []);
    });
  });
}

// 1. URL Scanner Endpoint
router.post('/scan/url', authenticateToken, async (req, res) => {
  const { url } = req.body;
  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }

  try {
    let parsedUrl;
    try {
      parsedUrl = new URL(url.startsWith('http') ? url : `http://${url}`);
    } catch (e) {
      return res.status(400).json({ error: 'Invalid URL format' });
    }

    const keywords = await getKeywords();
    let riskScore = 0;
    const flags = [];

    // Check HTTPS
    if (parsedUrl.protocol !== 'https:') {
      riskScore += 25;
      flags.push('Insecure HTTP protocol used instead of HTTPS');
    }

    // Check suspicious keywords in domain or path
    const fullUrlLower = url.toLowerCase();
    keywords.forEach(kw => {
      if (fullUrlLower.includes(kw.keyword.toLowerCase())) {
        riskScore += kw.risk_score;
        flags.push(`Suspicious keyword found: "${kw.keyword}" (${kw.category})`);
      }
    });

    // Check domain length or suspicious TLDs
    const hostname = parsedUrl.hostname;
    if (hostname.length > 30 || hostname.split('.').length > 4) {
      riskScore += 20;
      flags.push('Unusually long or complex domain structure');
    }

    const suspiciousTlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.buzz'];
    if (suspiciousTlds.some(tld => hostname.endsWith(tld))) {
      riskScore += 30;
      flags.push('High-risk or free TLD extension detected');
    }

    // Cap score at 100
    riskScore = Math.min(riskScore, 100);

    let riskLevel = 'LOW';
    let status = 'Safe Website';
    let recommendation = 'The website appears safe to visit, but always remain cautious.';

    if (riskScore >= 70) {
      riskLevel = 'HIGH';
      status = 'Suspicious / Phishing Website';
      recommendation = 'Avoid visiting this website! High probability of credential theft or scam.';
    } else if (riskScore >= 35) {
      riskLevel = 'MEDIUM';
      status = 'Potentially Suspicious';
      recommendation = 'Exercise caution. Verify the domain carefully before entering credentials.';
    }

    const result = {
      scan_type: 'url',
      input_data: url,
      risk_level: riskLevel,
      status,
      recommendation,
      details: JSON.stringify({
        risk_score: riskScore,
        flags,
        hostname: parsedUrl.hostname,
        protocol: parsedUrl.protocol
      })
    };

    // Save scan to database
    db.run(
      `INSERT INTO scans (user_id, scan_type, input_data, risk_level, status, recommendation, details) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, result.scan_type, result.input_data, result.risk_level, result.status, result.recommendation, result.details],
      function (err) {
        if (err) console.error('Error saving scan:', err.message);
        res.json({
          id: this ? this.lastID : null,
          ...result,
          details: JSON.parse(result.details)
        });
      }
    );

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Email / Message Content Analyzer Endpoint
router.post('/scan/email', authenticateToken, async (req, res) => {
  const { content } = req.body;
  if (!content) {
    return res.status(400).json({ error: 'Email content is required' });
  }

  try {
    const keywords = await getKeywords();
    let riskScore = 0;
    const flags = [];
    const contentLower = content.toLowerCase();

    keywords.forEach(kw => {
      if (contentLower.includes(kw.keyword.toLowerCase())) {
        riskScore += kw.risk_score;
        flags.push(`Suspicious keyword detected: "${kw.keyword}"`);
      }
    });

    // Check for urgency patterns
    if (contentLower.includes('urgent') || contentLower.includes('immediately') || contentLower.includes('suspended') || contentLower.includes('action required')) {
      riskScore += 25;
      flags.push('Urgent or threatening language designed to induce panic');
    }

    // Check for URLs inside email content
    const urlRegex = /(https?:\/\/[^\s]+)/g;
    const urlsInEmail = content.match(urlRegex) || [];
    if (urlsInEmail.length > 0) {
      riskScore += 20 * urlsInEmail.length;
      flags.push(`Contains ${urlsInEmail.length} embedded link(s)`);
    }

    riskScore = Math.min(riskScore, 100);

    let riskLevel = 'LOW';
    let status = 'Safe Email Content';
    let recommendation = 'No suspicious phishing indicators detected in the message.';

    if (riskScore >= 65) {
      riskLevel = 'HIGH';
      status = 'High Phishing Risk / Scam Detected';
      recommendation = 'Do not click any links or reply with sensitive information. Likely phishing attempt.';
    } else if (riskScore >= 30) {
      riskLevel = 'MEDIUM';
      status = 'Suspicious Language Detected';
      recommendation = 'Proceed with caution. Verify the sender through official channels.';
    }

    const result = {
      scan_type: 'email',
      input_data: content.length > 200 ? content.substring(0, 200) + '...' : content,
      risk_level: riskLevel,
      status,
      recommendation,
      details: JSON.stringify({
        risk_score: riskScore,
        flags,
        urls_found: urlsInEmail
      })
    };

    db.run(
      `INSERT INTO scans (user_id, scan_type, input_data, risk_level, status, recommendation, details) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [req.user.id, result.scan_type, result.input_data, result.risk_level, result.status, result.recommendation, result.details],
      function (err) {
        if (err) console.error('Error saving email scan:', err.message);
        res.json({
          id: this ? this.lastID : null,
          ...result,
          details: JSON.parse(result.details)
        });
      }
    );

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3. Get Scan History for Current User
router.get('/scans', authenticateToken, (req, res) => {
  const query = req.user.role === 'admin' 
    ? `SELECT s.*, u.name as user_name, u.email as user_email FROM scans s LEFT JOIN users u ON s.user_id = u.id ORDER BY s.created_at DESC`
    : `SELECT * FROM scans WHERE user_id = ? ORDER BY created_at DESC`;
  
  const params = req.user.role === 'admin' ? [] : [req.user.id];

  db.all(query, params, (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    const formatted = rows.map(r => ({
      ...r,
      details: r.details ? JSON.parse(r.details) : null
    }));
    res.json(formatted);
  });
});

// 4. Dashboard Statistics
router.get('/stats', authenticateToken, (req, res) => {
  const userId = req.user.id;
  const isAdmin = req.user.role === 'admin';

  const totalScansQuery = isAdmin ? `SELECT COUNT(*) as count FROM scans` : `SELECT COUNT(*) as count FROM scans WHERE user_id = ?`;
  const safeQuery = isAdmin ? `SELECT COUNT(*) as count FROM scans WHERE risk_level = 'LOW'` : `SELECT COUNT(*) as count FROM scans WHERE user_id = ? AND risk_level = 'LOW'`;
  const suspiciousQuery = isAdmin ? `SELECT COUNT(*) as count FROM scans WHERE risk_level IN ('MEDIUM', 'HIGH')` : `SELECT COUNT(*) as count FROM scans WHERE user_id = ? AND risk_level IN ('MEDIUM', 'HIGH')`;
  const recentQuery = isAdmin ? `SELECT s.*, u.name as user_name FROM scans s LEFT JOIN users u ON s.user_id = u.id ORDER BY s.created_at DESC LIMIT 5` : `SELECT * FROM scans WHERE user_id = ? ORDER BY s_created_at DESC LIMIT 5`; // wait, table alias

  // Let's execute queries properly
  db.serialize(() => {
    db.get(totalScansQuery, isAdmin ? [] : [userId], (err, totalRow) => {
      if (err) return res.status(500).json({ error: err.message });
      db.get(safeQuery, isAdmin ? [] : [userId], (err, safeRow) => {
        if (err) return res.status(500).json({ error: err.message });
        db.get(suspiciousQuery, isAdmin ? [] : [userId], (err, susRow) => {
          if (err) return res.status(500).json({ error: err.message });
          
          const recentSql = isAdmin 
            ? `SELECT s.*, u.name as user_name FROM scans s LEFT JOIN users u ON s.user_id = u.id ORDER BY s.created_at DESC LIMIT 5`
            : `SELECT * FROM scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 5`;
          
          db.all(recentSql, isAdmin ? [] : [userId], (err, recentRows) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({
              total_scans: totalRow.count,
              safe_scans: safeRow.count,
              suspicious_scans: susRow.count,
              recent_scans: (recentRows || []).map(r => ({
                ...r,
                details: r.details ? JSON.parse(r.details) : null
              }))
            });
          });
        });
      });
    });
  });
});

// 5. Admin Keyword Management Routes
router.get('/keywords', authenticateToken, (req, res) => {
  db.all(`SELECT * FROM keywords ORDER BY created_at DESC`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

router.post('/keywords', requireAdmin, (req, res) => {
  const { keyword, risk_score, category } = req.body;
  if (!keyword) return res.status(400).json({ error: 'Keyword is required' });

  db.run(
    `INSERT INTO keywords (keyword, risk_score, category) VALUES (?, ?, ?)`,
    [keyword.toLowerCase(), risk_score || 25, category || 'general'],
    function (err) {
      if (err) {
        if (err.message.includes('UNIQUE constraint failed')) {
          return res.status(400).json({ error: 'Keyword already exists' });
        }
        return res.status(500).json({ error: err.message });
      }
      res.status(201).json({ id: this.lastID, keyword, risk_score: risk_score || 25, category: category || 'general' });
    }
  );
});

router.delete('/keywords/:id', requireAdmin, (req, res) => {
  const { id } = req.params;
  db.run(`DELETE FROM keywords WHERE id = ?`, [id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: 'Keyword deleted successfully' });
  });
});

module.exports = router;
