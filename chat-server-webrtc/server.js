// server.js
// Self-hosted chat server with auth, contacts, file upload and WebRTC signaling for audio calls
const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const sqlite3 = require('sqlite3').verbose();
const bodyParser = require('body-parser');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret_in_production';
const PORT = parseInt(process.env.PORT || '3000', 10);
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

const upload = multer({ dest: UPLOAD_DIR, limits: { fileSize: 10 * 1024 * 1024 } });

const app = express();
app.use(bodyParser.json());
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(UPLOAD_DIR));

const db = new sqlite3.Database(path.join(__dirname, 'chat.db'));
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password_hash TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER,
    contact_id INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(owner_id, contact_id)
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id INTEGER,
    receiver_id INTEGER,
    text TEXT,
    file TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
});

function generateToken(user) {
  return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '30d' });
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'no token' });
  const parts = auth.split(' ');
  if (parts.length !== 2) return res.status(401).json({ error: 'invalid auth header' });
  const token = parts[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'invalid token' });
  }
}

// Register
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'username & password required' });
  try {
    const hash = await bcrypt.hash(password, 10);
    db.run(`INSERT INTO users (username, password_hash) VALUES (?, ?)`, [username, hash], function(err) {
      if (err) {
        if (err.code === 'SQLITE_CONSTRAINT') return res.status(400).json({ error: 'username_taken' });
        return res.status(500).json({ error: 'db' });
      }
      const user = { id: this.lastID, username };
      const token = generateToken(user);
      res.json({ user, token });
    });
  } catch (e) {
    res.status(500).json({ error: 'server' });
  }
});

// Login
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'username & password required' });
  db.get(`SELECT id, username, password_hash FROM users WHERE username = ?`, [username], async (err, row) => {
    if (err) return res.status(500).json({ error: 'db' });
    if (!row) return res.status(400).json({ error: 'invalid_credentials' });
    const ok = await bcrypt.compare(password, row.password_hash);
    if (!ok) return res.status(400).json({ error: 'invalid_credentials' });
    const user = { id: row.id, username: row.username };
    const token = generateToken(user);
    res.json({ user, token });
  });
});

// Add contact
app.post('/api/contacts', authMiddleware, (req, res) => {
  const ownerId = req.user.id;
  const { username } = req.body || {};
  if (!username) return res.status(400).json({ error: 'username required' });
  db.get(`SELECT id FROM users WHERE username = ?`, [username], (err, row) => {
    if (err) return res.status(500).json({ error: 'db' });
    if (!row) return res.status(404).json({ error: 'user_not_found' });
    const contactId = row.id;
    if (contactId === ownerId) return res.status(400).json({ error: 'cannot_add_self' });
    db.run(`INSERT OR IGNORE INTO contacts (owner_id, contact_id) VALUES (?, ?)`, [ownerId, contactId], function(err2) {
      if (err2) return res.status(500).json({ error: 'db' });
      res.json({ success: true });
    });
  });
});

// List contacts
app.get('/api/contacts', authMiddleware, (req, res) => {
  const ownerId = req.user.id;
  db.all(`SELECT u.id, u.username FROM contacts c JOIN users u ON c.contact_id = u.id WHERE c.owner_id = ? ORDER BY u.username`, [ownerId], (err, rows) => {
    if (err) return res.status(500).json({ error: 'db' });
    res.json(rows);
  });
});

// Upload file
app.post('/api/upload', authMiddleware, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'no_file' });
  const filename = path.basename(req.file.path);
  const url = `/uploads/${filename}`;
  res.json({ file: url });
});

// Send message via HTTP
app.post('/api/messages', authMiddleware, (req, res) => {
  const senderId = req.user.id;
  const { receiver_id, text, file } = req.body || {};
  if (!receiver_id) return res.status(400).json({ error: 'receiver_id required' });
  db.run(`INSERT INTO messages (sender_id, receiver_id, text, file) VALUES (?, ?, ?, ?)`, [senderId, receiver_id, text || null, file || null], function(err) {
    if (err) return res.status(500).json({ error: 'db' });
    const saved = {
      id: this.lastID,
      sender_id: senderId,
      receiver_id,
      text: text || null,
      file: file || null,
      created_at: new Date().toISOString()
    };
    broadcastToUsers([senderId, receiver_id], { type: 'message', data: saved });
    res.json(saved);
  });
});

// Get messages
app.get('/api/messages/:withId', authMiddleware, (req, res) => {
  const userId = req.user.id;
  const withId = parseInt(req.params.withId, 10);
  if (!withId) return res.status(400).json({ error: 'invalid id' });
  db.all(`SELECT * FROM messages WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?) ORDER BY id ASC`, [userId, withId, withId, userId], (err, rows) => {
    if (err) return res.status(500).json({ error: 'db' });
    res.json(rows);
  });
});

const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

// Map userId -> Set of ws
const clientsByUser = new Map();

function safeSend(ws, obj) {
  try { ws.send(JSON.stringify(obj)); } catch (e) {}
}

function broadcastToUsers(userIds, obj) {
  userIds.forEach(uid => {
    const set = clientsByUser.get(String(uid));
    if (set) {
      set.forEach(ws => {
        if (ws.readyState === WebSocket.OPEN) safeSend(ws, obj);
      });
    }
  });
}

wss.on('connection', (ws, req) => {
  let authUserId = null;
  let authTimeout = setTimeout(() => {
    if (!authUserId) try { ws.close(4001, 'auth timeout'); } catch(e) {}
  }, 10000);

  ws.on('message', (message) => {
    try {
      const data = JSON.parse(message);
      // auth message
      if (data.type === 'auth' && data.token) {
        try {
          const payload = jwt.verify(data.token, JWT_SECRET);
          authUserId = payload.id;
          const key = String(authUserId);
          if (!clientsByUser.has(key)) clientsByUser.set(key, new Set());
          clientsByUser.get(key).add(ws);
          safeSend(ws, { type: 'auth_ok', user: { id: payload.id, username: payload.username } });
        } catch (e) {
          safeSend(ws, { type: 'auth_error', error: 'invalid token' });
          try { ws.close(4002, 'invalid token'); } catch(e) {}
        }
        return;
      }

      if (!authUserId) return safeSend(ws, { error: 'not_authenticated' });

      // Chat message
      if (data.type === 'message') {
        const senderId = authUserId;
        const receiverId = data.receiver_id;
        const text = data.text || null;
        const file = data.file || null;
        db.run(`INSERT INTO messages (sender_id, receiver_id, text, file) VALUES (?, ?, ?, ?)`, [senderId, receiverId, text, file], function(err) {
          if (err) return;
          const saved = { id: this.lastID, sender_id: senderId, receiver_id, text, file, created_at: new Date().toISOString() };
          broadcastToUsers([senderId, receiverId], { type: 'message', data: saved });
        });
        return;
      }

      // WebRTC signaling messages
      // { type: 'call-offer', to: <userId>, offer: {...} }
      if (data.type === 'call-offer' && data.to) {
        broadcastToUsers([data.to], { type: 'call-offer', from: authUserId, offer: data.offer });
        return;
      }
      if (data.type === 'call-answer' && data.to) {
        broadcastToUsers([data.to], { type: 'call-answer', from: authUserId, answer: data.answer });
        return;
      }
      if (data.type === 'call-candidate' && data.to) {
        broadcastToUsers([data.to], { type: 'call-candidate', from: authUserId, candidate: data.candidate });
        return;
      }
      if (data.type === 'call-hangup' && data.to) {
        broadcastToUsers([data.to], { type: 'call-hangup', from: authUserId });
        return;
      }

    } catch (e) {
      // ignore
    }
  });

  ws.on('close', () => {
    clearTimeout(authTimeout);
    if (authUserId) {
      const key = String(authUserId);
      const set = clientsByUser.get(key);
      if (set) {
        set.delete(ws);
        if (set.size === 0) clientsByUser.delete(key);
      }
    }
  });
});

server.listen(PORT, () => {
  console.log(`Server running on http://0.0.0.0:${PORT}`);
});