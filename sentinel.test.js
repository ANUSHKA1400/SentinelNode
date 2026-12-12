const request = require('supertest');
const express = require('express');
const fs = require('fs');
const path = require('path');
const sentinel = require('./sentinel');

const app = express();
app.use(express.json());

// 1. Global Security Headers & Cookies (Do NOT put rateLimiter here)
app.use(sentinel.cspShield);
app.use(sentinel.cookieShield);

// 2. Honeypot Decoy Route
app.get('/.env', sentinel.honeypotGuard, (req, res) => res.send('ok'));

// 3. Dedicated Rate-Limiting Route (5 req/min threshold for isolation)
app.get('/api/rate-test', sentinel.rateLimiter(60000, 5), (req, res) => {
  res.json({ status: "success" });
});

// 4. Authentication Route (Anti-Account Enumeration)
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (username !== "admin" || password !== "SecretPass123") {
    return sentinel.genericAuthResponse(res);
  }
  res.json({ status: "success" });
});

// 5. Input Validation Route (ReDoS Worker Shield)
app.post('/api/validate-input', sentinel.redosShield('(a+)+$', 20), (req, res) => {
  res.json({ status: "success" });
});

// 6. Protected Route (Least Privilege RBAC)
app.get('/api/admin', (req, res, next) => {
  req.user = { role: req.headers['x-user-role'] || 'guest' };
  next();
}, sentinel.requireRole(['admin']), (req, res) => {
  res.json({ status: "admin_granted" });
});

// 7. Exception Test Route
app.get('/api/crash-test', (req, res, next) => {
  next(new Error("Database connection string leaked: mongodb://admin:secret@10.0.0.5:27017/db"));
});

// 8. Global Error Redactor (Must be placed AFTER all routes)
app.use(sentinel.exceptionMasker);

describe('SentinelNode Security Engine Integration Tests', () => {

  test('Sessions 1 & 3: Injects CSP headers & Secure HttpOnly cookies', async () => {
    const res = await request(app).get('/api/crash-test');
    expect(res.headers['content-security-policy']).toBeDefined();
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['set-cookie'][0]).toMatch(/HttpOnly/);
    expect(res.headers['set-cookie'][0]).toMatch(/SameSite=Strict/);
  });

  test('Sessions 2 & 4: Generates generic auth response (Anti-Account Enumeration)', async () => {
    const res = await request(app)
      .post('/api/login')
      .send({ username: 'invalidUser', password: 'wrongPassword' });
    expect(res.statusCode).toBe(401);
    expect(res.body.message).toBe("Invalid credentials or account details provided.");
  });

  test('Session 6: Redacts stack traces & database leaks', async () => {
    const res = await request(app).get('/api/crash-test');
    expect(res.statusCode).toBe(500);
    expect(res.body.referenceId).toBeDefined();
    expect(res.body.message).not.toMatch(/mongodb/);
  });

  test('Session 8: Enforces 20ms Worker Thread execution cap on catastrophic ReDoS', async () => {
    const res = await request(app)
      .post('/api/validate-input')
      .send({ input: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!' });
    expect(res.statusCode).toBe(429);
    expect(res.body.error).toBe("ReDoS Execution Timeout");
  });

  test('Session 8: Traps reconnaissance scanners via Honeypot & creates Fail2ban alert', async () => {
    const res = await request(app).get('/.env');
    expect(res.statusCode).toBe(404);

    const logPath = path.join(__dirname, '../logs/sentinel-fail2ban.log');
    expect(fs.existsSync(logPath)).toBe(true);
    const logContent = fs.readFileSync(logPath, 'utf8');
    expect(logContent).toMatch(/PATH=\/\.env/);
  });

  test('Sessions 2 & 4: Enforces Least Privilege RBAC authorization', async () => {
    const resForbidden = await request(app)
      .get('/api/admin')
      .set('x-user-role', 'guest');
    expect(resForbidden.statusCode).toBe(403);

    const resAllowed = await request(app)
      .get('/api/admin')
      .set('x-user-role', 'admin');
    expect(resAllowed.statusCode).toBe(200);
    expect(resAllowed.body.status).toBe("admin_granted");
  });

  test('Session 8: Enforces Sliding-Window Rate Limiting on burst traffic', async () => {
    for (let i = 0; i < 5; i++) {
      await request(app).get('/api/rate-test');
    }
    const resExceeded = await request(app).get('/api/rate-test');
    expect(resExceeded.statusCode).toBe(429);
    expect(resExceeded.body.error).toBe("Too Many Requests");
  });

});