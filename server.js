const express = require('express');
const sentinel = require('./sentinel');

const app = express();
app.use(express.json());

// Apply Global Headers & Cookie Hardening (Sessions 1, 3, 5)
app.use(sentinel.cspShield);
app.use(sentinel.cookieShield);

// Route 1: Anti-Account Enumeration Auth (Sessions 2 & 4)
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (username !== "admin" || password !== "SecretPass123") {
    return sentinel.genericAuthResponse(res);
  }
  res.json({ status: "success", message: "Authenticated successfully." });
});

// Route 2: ReDoS Protected Route (Session 8 - Worker Thread Hard 20ms Cap)
app.post('/api/validate-input', sentinel.redosShield('(a+)+$', 20), (req, res) => {
  res.json({ status: "success", match: req.regexMatch });
});

// Route 3: Exception Leak Masking Test (Session 6)
app.get('/api/crash-test', (req, res, next) => {
  next(new Error("Database connection leak: mongodb://admin:rootPass123@10.0.4.12:27017/prod_db"));
});

// Register Global Exception Masker (Session 6)
app.use(sentinel.exceptionMasker);

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 SentinelNode Security Engine running on http://localhost:${PORT}`);
});