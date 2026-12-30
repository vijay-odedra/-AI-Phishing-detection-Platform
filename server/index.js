const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs').promises;
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

const DATA_DIR = path.join(__dirname, 'data');
const USERS_PATH = path.join(DATA_DIR, 'users.json');
const SCANS_PATH = path.join(DATA_DIR, 'scans.json');
const KEYWORDS_PATH = path.join(DATA_DIR, 'keywords.json');
const SETTINGS_PATH = path.join(DATA_DIR, 'settings.json');
const JWT_SECRET = process.env.JWT_SECRET || 'phishing_detection_secret_key_998877';

// ============================================================
// DATA HELPERS (Preserves existing JSON data safely)
// ============================================================

async function readJson(filePath, fallback) {
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

async function writeJson(filePath, data) {
  await fs.writeFile(filePath, JSON.stringify(data, null, 2));
}

function normalizeRole(role) {
  return String(role || '').toUpperCase() === 'ADMIN' ? 'ADMIN' : 'USER';
}

function sanitizeUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: normalizeRole(user.role),
    status: user.status || 'active',
    created_at: user.created_at || null
  };
}

function parseDetails(details) {
  if (!details) return [];
  if (Array.isArray(details)) return details;
  try {
    const parsed = JSON.parse(details);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [String(details)];
  }
}

async function initData() {
  await fs.mkdir(DATA_DIR, { recursive: true });

  try {
    await fs.access(USERS_PATH);
    // Safe migration: ensure roles are strictly uppercase USER/ADMIN and status exists
    const users = await readJson(USERS_PATH, []);
    let changed = false;
    const migrated = users.map(u => {
      const normalizedRole = normalizeRole(u.role);
      const status = u.status || 'active';
      if (u.role !== normalizedRole || u.status !== status) changed = true;
      return { ...u, role: normalizedRole, status };
    });
    if (changed) await writeJson(USERS_PATH, migrated);
  } catch {
    const hashedAdminPassword = await bcrypt.hash('admin123', 10);
    const hashedUserPassword = await bcrypt.hash('user123', 10);
    const defaultUsers = [
      { id: uuidv4(), name: 'System Admin', email: 'admin@phishguard.com', password: hashedAdminPassword, role: 'ADMIN', status: 'active', created_at: new Date().toISOString() },
      { id: uuidv4(), name: 'Demo User', email: 'user@phishguard.com', password: hashedUserPassword, role: 'USER', status: 'active', created_at: new Date().toISOString() }
    ];
    await writeJson(USERS_PATH, defaultUsers);
  }

  try {
    await fs.access(SCANS_PATH);
  } catch {
    await writeJson(SCANS_PATH, []);
  }

  try {
    await fs.access(KEYWORDS_PATH);
  } catch {
    const defaultKeywords = [
      { id: 1, keyword: 'suspend', risk_score: 30, category: 'urgency' },
      { id: 2, keyword: 'verify', risk_score: 25, category: 'action' },
      { id: 3, keyword: 'bank', risk_score: 20, category: 'financial' },
      { id: 4, keyword: 'urgent', risk_score: 30, category: 'urgency' },
      { id: 5, keyword: 'password', risk_score: 35, category: 'credential' },
      { id: 6, keyword: 'login', risk_score: 25, category: 'credential' },
      { id: 7, keyword: 'free', risk_score: 15, category: 'scam' },
      { id: 8, keyword: 'security alert', risk_score: 35, category: 'urgency' },
      { id: 9, keyword: 'account locked', risk_score: 35, category: 'urgency' }
    ];
    await writeJson(KEYWORDS_PATH, defaultKeywords);
  }

  try {
    await fs.access(SETTINGS_PATH);
  } catch {
    await writeJson(SETTINGS_PATH, {
      platformName: 'AI Phishing Detection Platform',
      mediumRiskThreshold: 25,
      highRiskThreshold: 50,
      enableUrlScanner: true,
      enableEmailAnalyzer: true,
      enableMessageAnalyzer: true,
      updated_at: new Date().toISOString()
    });
  }
}

initData().catch(console.error);

// ============================================================
// AUTHENTICATION & AUTHORIZATION MIDDLEWARE
// ============================================================

/**
 * authenticateToken / authenticateUser:
 * Verifies JWT signature, fetches fresh user record from data store,
 * verifies account is active, and attaches authoritative role (never trusts client/JWT role).
 */
async function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const tokenUserId = payload.userId || payload.id;
    const users = await readJson(USERS_PATH, []);
    const user = users.find(u => u.id === tokenUserId);
    if (!user) {
      return res.status(401).json({ error: 'Account not found or session invalid' });
    }
    if ((user.status || 'active').toLowerCase() === 'disabled') {
      return res.status(403).json({ error: 'Account is disabled. Contact administrator.' });
    }
    req.user = sanitizeUser(user);
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

const authenticateUser = authenticateToken;

function requireUser(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  if (req.user.role !== 'USER') {
    return res.status(403).json({ error: 'USER access required' });
  }
  return next();
}

function requireAdmin(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  if (req.user.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  return next();
}

// ============================================================
// RISK ANALYSIS HELPERS
// ============================================================

async function getRiskThresholds() {
  const settings = await readJson(SETTINGS_PATH, {});
  return {
    medium: Number(settings.mediumRiskThreshold) || 25,
    high: Number(settings.highRiskThreshold) || 50
  };
}

function computeRiskLevel(score, thresholds) {
  if (score >= thresholds.high) return 'HIGH';
  if (score >= thresholds.medium) return 'MEDIUM';
  return 'LOW';
}

function buildScanStats(targetScans, daysParam) {
  const now = new Date();
  let filteredScans = targetScans;

  let days = 30;
  if (daysParam === 'all') {
    days = null;
  } else {
    const parsed = parseInt(daysParam, 10);
    if (!Number.isNaN(parsed) && parsed > 0) days = Math.min(parsed, 365);
  }

  if (days !== null) {
    const cutoff = now.getTime() - days * 24 * 60 * 60 * 1000;
    filteredScans = targetScans.filter(s => {
      const ts = new Date(s.created_at).getTime();
      return !Number.isNaN(ts) && ts >= cutoff;
    });
  }

  const totalScans = filteredScans.length;
  const safeScans = filteredScans.filter(s => s.risk_level === 'LOW').length;
  const mediumRiskScans = filteredScans.filter(s => s.risk_level === 'MEDIUM').length;
  const highRiskScans = filteredScans.filter(s => s.risk_level === 'HIGH').length;
  const suspiciousScans = mediumRiskScans + highRiskScans;

  const typeCounts = { url: 0, email: 0, message: 0 };
  filteredScans.forEach(s => {
    const t = String(s.type || 'url').toLowerCase();
    if (t === 'email') typeCounts.email += 1;
    else if (t === 'message') typeCounts.message += 1;
    else typeCounts.url += 1;
  });

  // Build activity timeline across 11 evenly spaced points (or per-day for 7 days)
  const timelineDays = days === 7 ? 7 : 30;
  const bucketStep = days === 7 ? 1 : 3;
  const labels = [];
  const urlSeries = [];
  const emailSeries = [];
  const messageSeries = [];

  const buckets = [];
  for (let i = timelineDays; i >= 0; i -= bucketStep) {
    const endDate = new Date(now);
    endDate.setHours(23, 59, 59, 999);
    endDate.setDate(now.getDate() - i);
    const startDate = new Date(endDate);
    startDate.setDate(endDate.getDate() - (bucketStep - 1));
    startDate.setHours(0, 0, 0, 0);
    buckets.push({
      label: endDate.toLocaleDateString('en-US', { month: 'short', day: '2-digit' }),
      start: startDate.getTime(),
      end: endDate.getTime(),
      url: 0,
      email: 0,
      message: 0
    });
  }

  filteredScans.forEach(s => {
    const ts = new Date(s.created_at).getTime();
    if (Number.isNaN(ts)) return;
    const match = buckets.find(b => ts >= b.start && ts <= b.end);
    if (match) {
      const t = String(s.type || 'url').toLowerCase();
      if (t === 'email') match.email += 1;
      else if (t === 'message') match.message += 1;
      else match.url += 1;
    }
  });

  buckets.forEach(b => {
    labels.push(b.label);
    urlSeries.push(b.url);
    emailSeries.push(b.email);
    messageSeries.push(b.message);
  });

  return {
    days: daysParam || '30',
    totalScans,
    safeScans,
    mediumRiskScans,
    highRiskScans,
    suspiciousScans,
    typeBreakdown: typeCounts,
    timeline: {
      labels,
      url: urlSeries,
      email: emailSeries,
      message: messageSeries
    }
  };
}

// ============================================================
// HEALTH CHECK
// ============================================================

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'Phishing Detection Platform API is running' });
});

// ============================================================
// AUTH ROUTES
// ============================================================

app.post('/api/auth/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }
  const cleanEmail = String(email).trim().toLowerCase();
  if (String(password).length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }

  const users = await readJson(USERS_PATH, []);
  if (users.some(u => u.email.toLowerCase() === cleanEmail)) {
    return res.status(400).json({ error: 'Email already registered' });
  }

  // Strictly hardcode USER role — never trust any role field from request body
  const hashedPassword = await bcrypt.hash(password, 10);
  const newUser = {
    id: uuidv4(),
    name: String(name).trim(),
    email: cleanEmail,
    password: hashedPassword,
    role: 'USER',
    status: 'active',
    created_at: new Date().toISOString()
  };

  users.push(newUser);
  await writeJson(USERS_PATH, users);

  const token = jwt.sign(
    { userId: newUser.id, id: newUser.id, role: 'USER' },
    JWT_SECRET,
    { expiresIn: '7d' }
  );

  return res.status(201).json({
    message: 'Registered successfully',
    token,
    user: sanitizeUser(newUser)
  });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  const cleanEmail = String(email).trim().toLowerCase();
  const users = await readJson(USERS_PATH, []);
  const user = users.find(u => u.email.toLowerCase() === cleanEmail);
  if (!user) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  if ((user.status || 'active').toLowerCase() === 'disabled') {
    return res.status(403).json({ error: 'Account is disabled. Contact administrator.' });
  }

  const valid = await bcrypt.compare(password, user.password);
  if (!valid) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  const role = normalizeRole(user.role);
  const token = jwt.sign(
    { userId: user.id, id: user.id, role },
    JWT_SECRET,
    { expiresIn: '7d' }
  );

  return res.json({
    message: 'Login successful',
    token,
    user: sanitizeUser(user)
  });
});

app.get('/api/auth/me', authenticateUser, async (req, res) => {
  return res.json(req.user);
});

app.post('/api/auth/forgot-password', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email is required' });
  return res.json({
    message: 'If an account matches that email, a password reset link has been queued (demo mode).'
  });
});

// Prevent any client-side role escalation attempt
app.put('/api/users/role', authenticateUser, (req, res) => {
  return res.status(403).json({ error: 'Forbidden: Role cannot be modified by user request' });
});
app.patch('/api/users/role', authenticateUser, (req, res) => {
  return res.status(403).json({ error: 'Forbidden: Role cannot be modified by user request' });
});

app.put('/api/profile', authenticateUser, async (req, res) => {
  if (req.body.role !== undefined && normalizeRole(req.body.role) !== req.user.role) {
    return res.status(403).json({ error: 'Forbidden: You cannot change your own role' });
  }
  const { name } = req.body;
  if (!name || !String(name).trim()) {
    return res.status(400).json({ error: 'Name is required' });
  }
  const users = await readJson(USERS_PATH, []);
  const idx = users.findIndex(u => u.id === req.user.id);
  if (idx === -1) return res.status(404).json({ error: 'User not found' });
  users[idx].name = String(name).trim();
  await writeJson(USERS_PATH, users);
  return res.json({ message: 'Profile updated', user: sanitizeUser(users[idx]) });
});

// ============================================================
// SCANNERS (URL, EMAIL, MESSAGE)
// ============================================================

app.post('/api/scan/url', authenticateUser, async (req, res) => {
  const { url } = req.body;
  if (!url) return res.status(400).json({ error: 'URL is required' });

  let riskScore = 0;
  const details = [];

  try {
    const rawUrl = String(url).trim();
    const parsed = new URL(rawUrl.startsWith('http://') || rawUrl.startsWith('https://') ? rawUrl : `http://${rawUrl}`);
    if (parsed.protocol !== 'https:') {
      riskScore += 25;
      details.push('Insecure HTTP protocol used (missing HTTPS)');
    } else {
      details.push('Secure HTTPS protocol detected');
    }

    const keywords = await readJson(KEYWORDS_PATH, []);
    const fullLower = parsed.href.toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    keywords.forEach(kw => {
      const k = kw.keyword.toLowerCase();
      if (hostname.includes(k)) {
        riskScore += kw.risk_score || 25;
        details.push(`Suspicious keyword found in domain: "${kw.keyword}"`);
      } else if (fullLower.includes(k)) {
        riskScore += Math.round((kw.risk_score || 20) * 0.6);
        details.push(`Suspicious keyword found in URL path: "${kw.keyword}"`);
      }
    });

    const suspiciousTlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.buzz', '.zip'];
    if (suspiciousTlds.some(tld => hostname.endsWith(tld))) {
      riskScore += 35;
      details.push('High-risk Top-Level Domain (TLD) extension detected');
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
      riskScore += 30;
      details.push('Raw IP address used instead of verified domain name');
    }

    if (hostname.split('.').length > 3) {
      riskScore += 20;
      details.push('Complex subdomain structure detected');
    }

    if (rawUrl.includes('@')) {
      riskScore += 25;
      details.push('Deceptive "@" character detected in URL');
    }

    riskScore = Math.min(riskScore, 100);
    const thresholds = await getRiskThresholds();
    const riskLevel = computeRiskLevel(riskScore, thresholds);
    const status = riskLevel === 'HIGH' ? 'Suspicious Website' : riskLevel === 'MEDIUM' ? 'Potential Warning' : 'Safe Website';
    const recommendation = riskLevel === 'HIGH'
      ? 'Avoid visiting. Do not enter passwords, OTPs, or banking details.'
      : riskLevel === 'MEDIUM'
        ? 'Proceed with caution. Verify the exact official domain before logging in.'
        : 'Website appears safe based on heuristic security checks.';

    const scanRecord = {
      id: uuidv4(),
      user_id: req.user.id,
      type: 'url',
      target: rawUrl,
      risk_score: riskScore,
      risk_level: riskLevel,
      status,
      recommendation,
      details: JSON.stringify(details),
      created_at: new Date().toISOString()
    };

    const scans = await readJson(SCANS_PATH, []);
    scans.unshift(scanRecord);
    await writeJson(SCANS_PATH, scans);

    return res.json({
      id: scanRecord.id,
      type: 'url',
      target: rawUrl,
      riskScore,
      riskLevel,
      status,
      recommendation,
      details,
      created_at: scanRecord.created_at
    });
  } catch {
    return res.status(400).json({ error: 'Invalid URL format. Example: https://example.com' });
  }
});

async function analyzeTextContent(content, type, userId) {
  let riskScore = 0;
  const details = [];
  const raw = String(content).trim();
  const lowerContent = raw.toLowerCase();

  const keywords = await readJson(KEYWORDS_PATH, []);
  keywords.forEach(kw => {
    const k = kw.keyword.toLowerCase();
    if (lowerContent.includes(k)) {
      riskScore += kw.risk_score || 20;
      details.push(`Suspicious keyword detected: "${kw.keyword}"`);
    }
  });

  const urgentWords = ['immediately', 'urgent', 'action required', 'suspended', 'locked', 'verify now', 'click here', 'expire', 'last warning'];
  urgentWords.forEach(uw => {
    if (lowerContent.includes(uw)) {
      riskScore += 12;
      details.push(`High-pressure urgency phrase: "${uw}"`);
    }
  });

  const scamPatterns = [
    { regex: /won|lottery|prize|reward|jackpot|claim/i, score: 25, msg: 'Lottery / reward bait language detected' },
    { regex: /otp|pin|cvv|social security|credit card|bank account/i, score: 30, msg: 'Sensitive credential or financial data request' },
    { regex: /₹|rs\.?|\$|usd|inr\s*\d/i, score: 10, msg: 'Monetary amount reference detected' }
  ];
  scamPatterns.forEach(p => {
    if (p.regex.test(raw)) {
      riskScore += p.score;
      details.push(p.msg);
    }
  });

  const urlRegex = /(https?:\/\/[^\s]+)/gi;
  const urls = raw.match(urlRegex) || [];
  if (urls.length > 0) {
    riskScore += urls.length * 15;
    details.push(`Contains ${urls.length} embedded link(s)`);
    urls.forEach(u => {
      if (u.toLowerCase().startsWith('http://')) {
        riskScore += 15;
        details.push('Embedded link uses insecure HTTP protocol');
      }
    });
  }

  if (details.length === 0) {
    details.push('No known phishing keywords or urgency patterns matched');
  }

  riskScore = Math.min(riskScore, 100);
  const thresholds = await getRiskThresholds();
  const riskLevel = computeRiskLevel(riskScore, thresholds);
  const label = type === 'message' ? 'Message' : 'Email Content';
  const status = riskLevel === 'HIGH'
    ? 'Possible Phishing Attempt Detected'
    : riskLevel === 'MEDIUM'
      ? `Suspicious ${label}`
      : `${label} Appears Safe`;
  const recommendation = riskLevel === 'HIGH'
    ? 'Do not click links, call unknown numbers, or share OTPs/passwords.'
    : riskLevel === 'MEDIUM'
      ? 'Verify the sender directly through official channels before acting.'
      : 'No obvious phishing indicators found, but always stay vigilant.';

  const scanRecord = {
    id: uuidv4(),
    user_id: userId,
    type,
    content: raw.length > 140 ? raw.substring(0, 140) + '...' : raw,
    full_content: raw,
    risk_score: riskScore,
    risk_level: riskLevel,
    status,
    recommendation,
    details: JSON.stringify(details),
    created_at: new Date().toISOString()
  };

  const scans = await readJson(SCANS_PATH, []);
  scans.unshift(scanRecord);
  await writeJson(SCANS_PATH, scans);

  return {
    id: scanRecord.id,
    type,
    target: scanRecord.content,
    riskScore,
    riskLevel,
    status,
    recommendation,
    details,
    created_at: scanRecord.created_at
  };
}

app.post('/api/scan/email', authenticateUser, async (req, res) => {
  const { content } = req.body;
  if (!content || !String(content).trim()) {
    return res.status(400).json({ error: 'Email content is required' });
  }
  try {
    const result = await analyzeTextContent(content, 'email', req.user.id);
    return res.json(result);
  } catch {
    return res.status(500).json({ error: 'Server error during email analysis' });
  }
});

app.post('/api/scan/message', authenticateUser, async (req, res) => {
  const { content } = req.body;
  if (!content || !String(content).trim()) {
    return res.status(400).json({ error: 'Message content is required' });
  }
  try {
    const result = await analyzeTextContent(content, 'message', req.user.id);
    return res.json(result);
  } catch {
    return res.status(500).json({ error: 'Server error during message analysis' });
  }
});

// ============================================================
// USER-SCOPED SCANS & STATS
// ============================================================

app.get('/api/scans', authenticateUser, async (req, res) => {
  const scans = await readJson(SCANS_PATH, []);
  // Strictly scope USER to their own scans only; ADMIN sees system-wide scans
  const scoped = req.user.role === 'ADMIN' ? scans : scans.filter(s => s.user_id === req.user.id);
  const formatted = scoped.map(s => ({
    ...s,
    details: parseDetails(s.details)
  }));
  return res.json(formatted);
});

app.get('/api/stats', authenticateUser, async (req, res) => {
  const scans = await readJson(SCANS_PATH, []);
  const scoped = req.user.role === 'ADMIN' ? scans : scans.filter(s => s.user_id === req.user.id);
  return res.json(buildScanStats(scoped, req.query.days || '30'));
});

// ============================================================
// ADMIN-ONLY MANAGEMENT ROUTES
// ============================================================

app.get('/api/admin/users', authenticateUser, requireAdmin, async (req, res) => {
  const users = await readJson(USERS_PATH, []);
  const scans = await readJson(SCANS_PATH, []);
  // Exclude ADMIN accounts from normal user management list
  const normalUsers = users
    .filter(u => normalizeRole(u.role) === 'USER')
    .map(u => ({
      ...sanitizeUser(u),
      scanCount: scans.filter(s => s.user_id === u.id).length
    }));
  return res.json(normalUsers);
});

app.get('/api/admin/admins', authenticateUser, requireAdmin, async (req, res) => {
  const users = await readJson(USERS_PATH, []);
  const admins = users.filter(u => normalizeRole(u.role) === 'ADMIN').map(sanitizeUser);
  return res.json(admins);
});

app.patch('/api/admin/users/:id/status', authenticateUser, requireAdmin, async (req, res) => {
  const { status } = req.body;
  if (!['active', 'disabled'].includes(status)) {
    return res.status(400).json({ error: 'Status must be "active" or "disabled"' });
  }
  const users = await readJson(USERS_PATH, []);
  const idx = users.findIndex(u => u.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'User not found' });
  if (normalizeRole(users[idx].role) === 'ADMIN') {
    return res.status(403).json({ error: 'Cannot disable an administrator account here' });
  }
  users[idx].status = status;
  await writeJson(USERS_PATH, users);
  return res.json({ message: `User status updated to ${status}`, user: sanitizeUser(users[idx]) });
});

app.get('/api/admin/logs', authenticateUser, requireAdmin, async (req, res) => {
  const scans = await readJson(SCANS_PATH, []);
  const users = await readJson(USERS_PATH, []);
  const userMap = new Map(users.map(u => [u.id, sanitizeUser(u)]));
  const logs = scans.map(s => {
    const owner = userMap.get(s.user_id);
    return {
      ...s,
      details: parseDetails(s.details),
      user_name: owner ? owner.name : 'Unknown User',
      user_email: owner ? owner.email : '—',
      user_role: owner ? owner.role : 'USER'
    };
  });
  return res.json(logs);
});

app.get('/api/admin/analytics', authenticateUser, requireAdmin, async (req, res) => {
  const scans = await readJson(SCANS_PATH, []);
  const users = await readJson(USERS_PATH, []);
  const keywords = await readJson(KEYWORDS_PATH, []);
  const stats = buildScanStats(scans, req.query.days || '30');
  return res.json({
    ...stats,
    totalUsers: users.filter(u => normalizeRole(u.role) === 'USER').length,
    activeUsers: users.filter(u => normalizeRole(u.role) === 'USER' && (u.status || 'active') === 'active').length,
    disabledUsers: users.filter(u => normalizeRole(u.role) === 'USER' && u.status === 'disabled').length,
    totalAdmins: users.filter(u => normalizeRole(u.role) === 'ADMIN').length,
    totalKeywords: keywords.length
  });
});

app.get('/api/admin/settings', authenticateUser, requireAdmin, async (req, res) => {
  const settings = await readJson(SETTINGS_PATH, {});
  return res.json(settings);
});

app.put('/api/admin/settings', authenticateUser, requireAdmin, async (req, res) => {
  const current = await readJson(SETTINGS_PATH, {});
  const updated = {
    ...current,
    platformName: req.body.platformName ? String(req.body.platformName).trim() : current.platformName,
    mediumRiskThreshold: Number(req.body.mediumRiskThreshold) || current.mediumRiskThreshold || 25,
    highRiskThreshold: Number(req.body.highRiskThreshold) || current.highRiskThreshold || 50,
    enableUrlScanner: req.body.enableUrlScanner !== undefined ? Boolean(req.body.enableUrlScanner) : current.enableUrlScanner,
    enableEmailAnalyzer: req.body.enableEmailAnalyzer !== undefined ? Boolean(req.body.enableEmailAnalyzer) : current.enableEmailAnalyzer,
    enableMessageAnalyzer: req.body.enableMessageAnalyzer !== undefined ? Boolean(req.body.enableMessageAnalyzer) : current.enableMessageAnalyzer,
    updated_at: new Date().toISOString()
  };
  await writeJson(SETTINGS_PATH, updated);
  return res.json({ message: 'Settings saved', settings: updated });
});

// ============================================================
// KEYWORD ROUTES (ADMIN ONLY)
// ============================================================

app.get('/api/keywords', authenticateUser, requireAdmin, async (req, res) => {
  const keywords = await readJson(KEYWORDS_PATH, []);
  return res.json(keywords.map(kw => ({
    id: kw.id,
    keyword: kw.keyword,
    risk_score: kw.risk_score || 25,
    category: kw.category || 'general'
  })));
});

app.post('/api/keywords', authenticateUser, requireAdmin, async (req, res) => {
  const { keyword, risk_score, category } = req.body;
  if (!keyword || !String(keyword).trim()) {
    return res.status(400).json({ error: 'Keyword is required' });
  }
  const keywords = await readJson(KEYWORDS_PATH, []);
  const lowerKw = String(keyword).trim().toLowerCase();
  if (keywords.some(kw => kw.keyword.toLowerCase() === lowerKw)) {
    return res.status(400).json({ error: 'Keyword already exists' });
  }
  const newKeywordObj = {
    id: keywords.length ? Math.max(...keywords.map(k => Number(k.id) || 0)) + 1 : 1,
    keyword: lowerKw,
    risk_score: Math.min(Math.max(Number(risk_score) || 25, 5), 100),
    category: category ? String(category).trim().toLowerCase() : 'custom'
  };
  keywords.push(newKeywordObj);
  await writeJson(KEYWORDS_PATH, keywords);
  return res.status(201).json({ message: 'Keyword added', keyword: newKeywordObj });
});

app.delete('/api/keywords/:keyword', authenticateUser, requireAdmin, async (req, res) => {
  const keywordToDelete = decodeURIComponent(req.params.keyword).toLowerCase();
  const keywords = await readJson(KEYWORDS_PATH, []);
  const filtered = keywords.filter(kw => kw.keyword.toLowerCase() !== keywordToDelete);
  if (filtered.length === keywords.length) {
    return res.status(404).json({ error: 'Keyword not found' });
  }
  await writeJson(KEYWORDS_PATH, filtered);
  return res.json({ message: 'Keyword deleted' });
});

// ============================================================
// SERVE FRONTEND (SPA Routing)
// ============================================================

const PUBLIC_DIR = path.join(__dirname, '../public');
app.use(express.static(PUBLIC_DIR));

app.get('*', (req, res) => {
  if (req.path.startsWith('/api')) {
    return res.status(404).json({ error: 'API endpoint not found' });
  }
  return res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
