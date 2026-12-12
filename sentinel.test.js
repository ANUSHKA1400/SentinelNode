const request = require('supertest');
const express = require('express');
const sentinel = require('./sentinel');

const app = express();
app.use(express.json());
app.use(sentinel.cspShield);
app.use(sentinel.cookieShield);

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (username !== "admin" || password !== "SecretPass123") {
    return sentinel.genericAuthResponse(res);
  }
  res.json({ status: "success" });
});

app.post('/api/validate-input', sentinel.redosShield('(a+)+$', 20), (req, res) => {
  res.json({ status: "success" });
});

app.get('/api/crash-test', (req, res, next) => {
  next(new Error("Database connection string leaked: mongodb://admin:secret@10.0.0.5:27017/db"));
});

app.use(sentinel.exceptionMasker);

describe('SentinelNode Security Engine Integration Tests', () => {

  test('Session 1 & 3: Injects CSP headers & Secure HttpOnly cookies', async () => {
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

});