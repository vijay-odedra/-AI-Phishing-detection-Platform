const express = require('express');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const router = express.Router();

// Data directory path
const DATA_DIR = path.join(__dirname, '..', 'data');
const JWT_SECRET = process.env.JWT_SECRET || 'phishing_detection_secret_key_998877';

// Helper: load users from data
async function loadUsers() {
  try {
    const data = await fs.promises.readFile(path.join(DATA_DIR, 'users.json'), 'utf8');
    return JSON.parse(data);
  } catch {
    return [];
  }
}

// Helper: save users to data
async function saveUsers(users) {
  await fs.promises.writeFile(path.join(DATA_DIR, 'users.json'), JSON.stringify(users, null, 2));
}

// Helper: get user by email
async function getUserByEmail(email) {
  const users = await loadUsers();
  return users.find(u => u.email === email);
}

// Register
router.post('/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  try {
    const users = await loadUsers();
    
    if (users.some(u => u.email === email)) {
      return res.status(400).json({ error: 'Email already registered' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = {
      id: uuidv4(),
      name,
      email,
      password: hashedPassword,
      role: 'user',
      created_at: new Date().toISOString()
    };
    
    users.push(newUser);
    await saveUsers(users);

    const token = jwt.sign({ id: newUser.id, email: newUser.email, role: newUser.role, name: newUser.name }, JWT_SECRET, { expiresIn: '7d' });
    
    res.status(201).json({
      message: 'User registered successfully',
      token,
      user: { id: newUser.id, name, email, role: 'user' }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Login
router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password required' });
  }

  try {
    const users = await loadUsers();
    const user = users.find(u => u.email === email);
    
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '7d' });
    
    res.json({
      message: 'Login successful',
      token,
      user: { id: user.id, name: user.name, email: user.email, role: user.role }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Get Current User Profile
router.get('/me', async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token || !token.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Access token required' });
    }
    
    const actualToken = token.split(' ')[1];
    const payload = jwt.verify(actualToken, JWT_SECRET);
    
    const users = await loadUsers();
    const user = users.find(u => u.id === payload.id);
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    res.json({
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      created_at: user.created_at
    });
  } catch (err) {
    res.status(403).json({ error: 'Invalid or expired token' });
  }
});

module.exports = router;
