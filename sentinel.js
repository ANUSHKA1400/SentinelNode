const crypto = require('crypto');
const { Worker } = require('worker_threads');
const path = require('path');
const fs = require('fs');

// Log path for Fail2ban log stream
const LOG_FILE = path.join(__dirname, '../logs/sentinel-fail2ban.log');
if (!fs.existsSync(path.dirname(LOG_FILE))) {
  fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
}

// In-memory IP tracking map for sliding-window rate limiting
const requestCounts = new Map();

// Magic-byte signatures for raw binary file validation (Session 3)
const MAGIC_BYTES = {
  'image/jpeg': [0xFF, 0xD8, 0xFF],
  'image/png':  [0x89, 0x50, 0x4E, 0x47],
  'application/pdf': [0x25, 0x50, 0x44, 0x46]
};

// Reconnaissance paths monitored by Honeypot (Session 8)
const HONEYPOT_PATHS = [
  '/.env', '/.git/config', '/admin/config', '/wp-admin', '/phpmyadmin', '/backup.sql'
];

const sentinel = {
  // 1. Cookie & Session Hardening (Sessions 1 & 5)
  cookieShield: (req, res, next) => {
    res.cookie('sessionId', crypto.randomBytes(32).toString('hex'), {
      httpOnly: true,     // Prevents XSS script access to session cookies
      secure: true,       // Enforces HTTPS-only cookie transmission
      sameSite: 'Strict'  // Mitigates Cross-Site Request Forgery (CSRF)
    });
    next();
  },

  // 2. Dynamic CSP & Security Headers (Session 3)
  cspShield: (req, res, next) => {
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';"
    );
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    next();
  },

  // 3. Raw Magic-Byte File Signature Validator (Session 3)
  magicByteValidator: (allowedMimeType) => {
    return (req, res, next) => {
      if (!req.file || !req.file.buffer) return next();
      
      const buffer = req.file.buffer;
      const expectedBytes = MAGIC_BYTES[allowedMimeType];

      if (!expectedBytes) {
        return res.status(400).json({ error: "Unsupported MIME type verification." });
      }

      const matches = expectedBytes.every((byte, idx) => buffer[idx] === byte);
      if (!matches) {
        return res.status(422).json({ 
          error: "Unprocessable Entity", 
          message: "File header signature mismatch (spoofed file extension detected)." 
        });
      }
      next();
    };
  },

  // 4. ReDoS Worker-Thread Shield with Hard Time Cap (Session 8)
  redosShield: (pattern, timeoutMs = 20) => {
    return (req, res, next) => {
      const input = req.body?.input || req.query?.input || "";
      const workerScript = path.join(__dirname, 'redos-worker.js');

      const worker = new Worker(workerScript, {
        workerData: { pattern, flags: 'g', text: input }
      });

      let timer = setTimeout(() => {
        worker.terminate();
        return res.status(429).json({
          error: "ReDoS Execution Timeout",
          message: `Regex evaluation exceeded safety limit of ${timeoutMs}ms (Event-Loop Freeze Mitigated).`
        });
      }, timeoutMs);

      worker.on('message', (msg) => {
        clearTimeout(timer);
        if (msg.success) {
          req.regexMatch = msg.match;
          next();
        } else {
          res.status(400).json({ error: "Invalid Regex Pattern" });
        }
      });

      worker.on('error', (err) => {
        clearTimeout(timer);
        res.status(500).json({ error: "Worker Thread Error", message: err.message });
      });
    };
  },

  // 5. Generic Auth Handler (Sessions 2 & 4 - Anti-Account Enumeration)
  genericAuthResponse: (res) => {
    return res.status(401).json({
      error: "Authentication Failed",
      message: "Invalid credentials or account details provided."
    });
  },

  // 6. Global Exception & Stack Trace Redactor (Session 6)
  exceptionMasker: (err, req, res, next) => {
    const errorId = crypto.randomUUID();
    console.error(`[SentinelNode Security Log] [RefID: ${errorId}] ${new Date().toISOString()} - ${err.stack}`);

    res.status(500).json({
      status: 500,
      error: "Internal Security Error",
      referenceId: errorId,
      message: "An unexpected error occurred. Internal stack traces and backend paths redacted."
    });
  },

  // 7. Active Honeypot Decoy & Fail2ban Logger (Session 8)
  honeypotGuard: (req, res, next) => {
    const normalizedPath = req.path.toLowerCase();
    if (HONEYPOT_PATHS.includes(normalizedPath)) {
      const clientIp = req.ip || req.connection.remoteAddress;
      const timestamp = new Date().toISOString();
      const logEntry = `[${timestamp}] FAIL2BAN_ALERT IP=${clientIp} PATH=${req.path} METHOD=${req.method}\n`;

      fs.appendFile(LOG_FILE, logEntry, (err) => {
        if (err) console.error('Honeypot log error:', err);
      });

      return res.status(404).send('Not Found');
    }
    next();
  },

  // 8. Zero-Dependency Sliding-Window Rate Limiter (Session 8)
  rateLimiter: (windowMs = 60000, maxRequests = 100) => {
    return (req, res, next) => {
      const clientIp = req.ip || req.connection.remoteAddress;
      const now = Date.now();

      if (!requestCounts.has(clientIp)) requestCounts.set(clientIp, []);
      const timestamps = requestCounts.get(clientIp);
      const validTimestamps = timestamps.filter(t => now - t < windowMs);

      if (validTimestamps.length >= maxRequests) {
        return res.status(429).json({
          error: "Too Many Requests",
          message: "Sliding window rate limit exceeded."
        });
      }

      validTimestamps.push(now);
      requestCounts.set(clientIp, validTimestamps);
      next();
    };
  },

  // 9. Least Privilege Role-Based Access Control (Sessions 2 & 4)
  requireRole: (allowedRoles = []) => {
    return (req, res, next) => {
      const userRole = req.user ? req.user.role : 'guest';
      if (!allowedRoles.includes(userRole)) {
        return res.status(403).json({
          error: "Forbidden",
          message: "Access denied: Insufficient privileges."
        });
      }
      next();
    };
  }
};

module.exports = sentinel;