const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();

// =======================
// CONFIG
// =======================

const JWT_SECRET = process.env.JWT_SECRET;

// =======================
// MIDDLEWARE
// =======================

app.use(cors());
app.use(express.json());

// =======================
// DATABASE CONNECTION
// =======================

const db = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  port: 3306,
  waitForConnections: true,
  connectionLimit: 5,
  queueLimit: 0
});

// =======================
// BASIC ROUTES
// =======================

app.get('/', (req, res) => {
  res.json({
    status: true,
    message: "Temple Backend Running Successfully (Render)"
  });
});

app.get('/health', (req, res) => {
  res.status(200).send("OK");
});

// =======================
// JWT AUTH MIDDLEWARE
// =======================

function authenticateToken(req, res, next) {

  const authHeader = req.headers['authorization'];

  if (!authHeader) {
    return res.status(401).json({
      status: false,
      message: "Access denied. No token provided."
    });
  }

  const token = authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({
      status: false,
      message: "Invalid token format"
    });
  }

  jwt.verify(token, JWT_SECRET, (err, decoded) => {

    if (err) {
      return res.status(403).json({
        status: false,
        message: "Invalid or expired token"
      });
    }

    req.user = decoded;
    next();
  });
}

// =======================
// ADMIN ROLE MIDDLEWARE
// =======================

function requireAdmin(req, res, next) {

  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({
      status: false,
      message: "Admin access required"
    });
  }

  next();
}

// =======================
// REGISTER API
// =======================

app.post('/register', async (req, res) => {

  const { full_name, email, phone, password, membership_type } = req.body;

  if (!full_name || !email || !phone || !password) {
    return res.status(400).json({
      status: false,
      message: "All fields are required"
    });
  }

  db.query('SELECT * FROM users WHERE email = ?', [email], async (err, result) => {

    if (err) {
      return res.status(500).json({ status: false, error: err.message });
    }

    if (result.length > 0) {
      return res.status(400).json({
        status: false,
        message: "Email already registered"
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    db.query(
      'INSERT INTO users (full_name, email, phone, password, membership_type, role) VALUES (?, ?, ?, ?, ?, ?)',
      [
        full_name,
        email,
        phone,
        hashedPassword,
        membership_type || 'free',
        'user' // default role
      ],
      (err) => {

        if (err) {
          return res.status(500).json({ status: false, error: err.message });
        }

        res.json({
          status: true,
          message: "User registered successfully"
        });
      }
    );
  });
});

// =======================
// LOGIN API
// =======================

app.post('/login', (req, res) => {

  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({
      status: false,
      message: "Email and password required"
    });
  }

  db.query('SELECT * FROM users WHERE email = ?', [email], async (err, result) => {

    if (err) {
      return res.status(500).json({ status: false, error: err.message });
    }

    if (result.length === 0) {
      return res.status(400).json({
        status: false,
        message: "User not found"
      });
    }

    const user = result[0];

    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(400).json({
        status: false,
        message: "Invalid password"
      });
    }

    // 🔥 CLEAN TOKEN
    const token = jwt.sign(
      {
        id: user.id,
        email: user.email,
        role: user.role
      },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      status: true,
      message: "Login successful",
      token: token
    });

  });
});

// =======================
// PROFILE API (Protected)
// =======================

app.get('/profile', authenticateToken, (req, res) => {

  db.query(
    'SELECT id, full_name, email, phone, membership_type, role, created_at FROM users WHERE id = ?',
    [req.user.id],
    (err, result) => {

      if (err) {
        return res.status(500).json({
          status: false,
          error: err.message
        });
      }

      if (result.length === 0) {
        return res.status(404).json({
          status: false,
          message: "User not found"
        });
      }

      res.json({
        status: true,
        user: result[0]
      });
    }
  );
});

// =======================
// ADMIN DASHBOARD
// =======================

app.get('/admin-dashboard', authenticateToken, requireAdmin, (req, res) => {

  res.json({
    status: true,
    message: "Welcome Admin",
    user: req.user
  });

});

// =======================
// START SERVER
// =======================

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
});
