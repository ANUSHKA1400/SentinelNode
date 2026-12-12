const crypto = require('crypto');
const { Worker } = require('worker_threads');
const path = require('path');

// Magic-byte signatures for raw binary file validation (Session 3)
const MAGIC_BYTES = {
  'image/jpeg': [0xFF, 0xD8, 0xFF],
  'image/png':  [0x89, 0x50, 0x4E, 0x47],
  'application/pdf': [0x25, 0x50, 0x44, 0x46]
};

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
  }
};

module.exports = sentinel;