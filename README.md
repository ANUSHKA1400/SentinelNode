## 🛡️ SentinelNode — Production-Grade Express.js Runtime Security Engine

**SentinelNode** is a zero-dependency Express.js runtime security and vulnerability hardening engine built in **TypeScript/JavaScript** to defend Node.js web applications against application-layer threats [1, 2]. Designed in direct alignment with the **C-DAC Secure Programming Curriculum (Sessions 1–8)** [2], it addresses critical single-threaded Node.js runtime risks—such as event-loop freezing via Regular Expression Denial of Service (ReDoS), polyglot file upload attacks, and sensitive information exposure through unhandled stack traces [2].

---

### 🏛️ Syllabus-to-Feature Architecture Mapping

| Syllabus Session | Security Vector | SentinelNode Implementation |
| :--- | :--- | :--- |
| **Sessions 1 & 5** | Cookie & Session Lifecycle Security | Cryptographically signed session cookies tagged with `HttpOnly`, `SameSite=Strict`, and `Secure` attributes [2]. |
| **Sessions 2 & 4** | Anti-Account Enumeration | Standardized 401 generic authentication responses masking valid vs. invalid account state [2]. |
| **Session 3** | Input Validation & Defense-in-Depth | Raw buffer magic-byte binary signature verification (JPEG, PNG, PDF) and dynamic `Content-Security-Policy` header injection [2]. |
| **Session 6** | Information Exposure via Error Leaks | Global exception interceptor masking database connection strings, server file paths, and unhandled stack traces into unique UUID tracking IDs [2]. |
| **Session 7** | Container Execution Boundaries | Multi-stage rootless Dockerfile execution with read-only filesystems and `.env` secret mounting [1, 2]. |
| **Session 8** | ReDoS & Event-Loop Freeze Shield | V8 `worker_threads` regex evaluator enforcing a strict **20ms execution time cap** to prevent catastrophic event-loop blocking [2]. |

---

### ⚙️ Quick Start

```bash
# Clone repository
git clone [suspicious link removed]
cd SentinelNode

# Install dependencies and start server
npm install
node server.js

# Run integration test suite
npm test
