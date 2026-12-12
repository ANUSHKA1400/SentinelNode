# 🛡️ SentinelNode — Production-Grade Express/Node.js Runtime Security Engine

SentinelNode is a lightweight, zero-dependency Express.js runtime security and vulnerability hardening engine designed to mitigate web application attacks at the middleware layer. 

Built in alignment with the **C-DAC Secure Programming Curriculum (Sessions 1–8)**.

---

## 🏛️ Syllabus-to-Feature Architecture Mapping

| Syllabus Session | Security Vector | SentinelNode Implementation |
| :--- | :--- | :--- |
| **Session 1 & 5** | Cookie & Session Lifecycle Security | Cryptographically signed session cookies tagged with `HttpOnly`, `SameSite=Strict`, and `Secure` attributes. |
| **Session 2 & 4** | Anti-Account Enumeration | Standardized 401 generic authentication responses masking valid vs. invalid user details. |
| **Session 3** | Input Validation & Defense-in-Depth | Raw buffer magic-byte file signature validation (JPEG, PNG, PDF) and dynamic `Content-Security-Policy` header injection. |
| **Session 6** | Information Exposure via Error Leaks | Global exception interceptor masking database connection strings, paths, and stack traces into unique UUID tracking IDs. |
| **Session 7** | Container Execution Boundaries | Multi-stage rootless `Dockerfile` execution with read-only filesystems and `.env` secret mounting. |
| **Session 8** | ReDoS & Event-Loop Freeze Shield | V8 `worker_threads` regex evaluator with a strict **20ms execution time cap** preventing catastrophic event-loop blocking. |

---

## 🚀 Quickstart

### 1. Local Execution
```bash
npm install
node server.js