# QR Shield AI

**QR Shield AI** is a full-stack cybersecurity web application that decodes QR code payloads and evaluates URLs, payment requests, and text payloads for phishing, malware, and fraud risks before a user trusts or opens them.

---

## Problem Statement

QR codes hide their destination behind a visual matrix, making it difficult for users to inspect a link or payment request before scanning. Attackers exploit this through phishing URLs, typosquatted domains, malicious downloads, fake UPI payment links, and QR-code sticker replacement attacks. QR Shield AI adds an inspection and threat-intelligence layer between scanning a QR code and acting on its payload.

---

## Implemented Features

- **QR Code Scanning & Decoding (`frontend/scanner.html`)**: Live camera scanning and image file upload/drag-and-drop using `html5-qrcode`, plus interactive demo modes (`?demo=safe`, `?demo=dangerous`).
- **Multi-Signal Threat Engine (`backend/services/riskEngine.js`)**: Combines Google Safe Browsing, VirusTotal, structural payload checks, community scam reports, and AI contextual analysis into an explainable 0–100 risk score.
- **Offline Client-Side Fallback (`frontend/assets/js/analysis.js`)**: Parses URLs, UPI, Wi-Fi, Email, Phone, SMS, and vCard payloads locally in the browser when the backend API is unreachable.
- **Scan History (`frontend/history.html`)**: Searchable and filterable scan log with JSON export, backed by `GET /scans` when authenticated or `localStorage` when offline/anonymous.
- **Scam Reporting (`frontend/report.html`)**: Incident submission form with optional screenshot attachment (`POST /report` + `localStorage` fallback).
- **Authentication (`frontend/login.html`, `frontend/signup.html`)**: Email/password signup and login with JWT sessions, plus Google sign-in endpoint (`POST /auth/google`).
- **Admin / Police SOC Console (`frontend/admin.html`)**: Role-protected threat intelligence dashboard with analytics, geospatial map, threat blocking, and report moderation.
- **Diagnostics & PWA (`frontend/diagnostic.html`, `frontend/service-worker.js`, `frontend/manifest.json`)**: Connectivity diagnostics page and service-worker offline fallback (`frontend/offline.html`).

---

## Technology Stack

- **Frontend:** Vanilla HTML5, CSS3, JavaScript (ES6+), `html5-qrcode@2.3.8` (CDN), Leaflet & Chart.js (CDN in `admin.html`). No Node.js build step required.
- **Backend:** Node.js, Express (`^4.19.2`), Axios, Helmet, CORS, `express-rate-limit`, `bcryptjs`, `jsonwebtoken`, `dotenv`.
- **Database & Auth:** Firebase Admin SDK (Firestore, Auth, Storage) with automatic **In-Memory Sandbox Mode** (`backend/services/sandboxDb.js`) when Firebase credentials are omitted.

---

## Folder Structure

```text
QRSheildAI/
├── frontend/
│   ├── assets/
│   │   ├── css/style.css
│   │   ├── data/phishing.json
│   │   └── js/
│   │       ├── analysis.js
│   │       ├── config.js
│   │       ├── history.js
│   │       ├── report.js
│   │       ├── scanner.js
│   │       └── utils.js
│   ├── index.html
│   ├── scanner.html
│   ├── history.html
│   ├── report.html
│   ├── about.html
│   ├── login.html
│   ├── signup.html
│   ├── admin.html
│   ├── diagnostic.html
│   ├── offline.html
│   ├── manifest.json
│   └── service-worker.js
├── backend/
│   ├── config/
│   │   ├── db.js
│   │   └── firebase.js
│   ├── controllers/
│   │   ├── adminController.js
│   │   ├── authController.js
│   │   ├── reportController.js
│   │   └── scanController.js
│   ├── middleware/
│   │   ├── adminMiddleware.js
│   │   └── authMiddleware.js
│   ├── routes/
│   │   ├── adminRoutes.js
│   │   ├── authRoutes.js
│   │   ├── reportRoutes.js
│   │   └── scanRoutes.js
│   ├── services/
│   │   ├── googleSafeBrowsing.js
│   │   ├── openRouter.js
│   │   ├── riskEngine.js
│   │   ├── sandboxDb.js
│   │   ├── severityPolicy.js
│   │   ├── virusTotal.js
│   │   ├── testAiProvider.js
│   │   ├── testPipeline.js
│   │   ├── testRegression.js
│   │   └── testRiskEngine.js
│   ├── .env.example
│   ├── package.json
│   ├── package-lock.json
│   └── server.js
├── .gitignore
└── README.md
```

---

## Scan-Processing & Risk-Scoring Workflow

1. **Payload Extraction:** `frontend/scanner.html` decodes QR content via camera or image upload and sends `POST /scan` to the backend (falling back to `analyzeQRContent()` in `frontend/assets/js/analysis.js` if the backend is unavailable).
2. **Type Detection & Caching:** `backend/controllers/scanController.js` classifies the payload (`Website`, `UPI`, `WiFi`, `Email`, `Phone`, `SMS`, `vCard`, `Text`, etc.) and checks an in-memory 5-minute TTL cache.
3. **Parallel Threat Intelligence:**
   - **Google Safe Browsing** (`backend/services/googleSafeBrowsing.js`, URLs only): **0–40 pts**
   - **VirusTotal** (`backend/services/virusTotal.js`, URLs only): **0–30 pts**
   - **Structural Signals** (`backend/services/riskEngine.js`): **0–15 pts** (HTTP, URL shorteners, IP hostnames, punycode, excessive subdomains, malformed UPI/Email/Phone)
   - **Community Reports** (Firestore / `sandboxDb`): **0–10 pts**
   - **AI Contextual Analysis** (`backend/services/openRouter.js` — Cerebras primary, OpenRouter secondary, local fallback): **0–15 pts** (only applied when `confidence >= 60`)
4. **Deterministic Overrides & Severity Policy (`backend/services/severityPolicy.js`):**
   - Safe Browsing `MALWARE` / `SOCIAL_ENGINEERING` or VirusTotal `>= 10` malicious engines floors the score at **70**.
   - Safe Browsing match + VirusTotal `>= 5` malicious engines floors the score at **85**.
   - Score buckets: `0–20` Safe, `21–40` Low Risk, `41–60` Medium Risk, `61–80` High Risk, `81–100` Critical.

---

## Prerequisites

- **Node.js** (v18+ recommended) and **npm**
- **Python 3** (or any static file server such as `npx serve`) for serving `frontend/` locally

---

## Local Setup & Running

### 1. Configure Backend Environment

```bash
cd backend
npm install
cp .env.example .env
```

Edit `backend/.env` with your keys (or leave optional provider keys blank to run in **Sandbox Fallback Mode**).

Required/supported variables (see `backend/.env.example`):
- `PORT` (default `5000`)
- `NODE_ENV` (`development` or `production`)
- `JWT_SECRET` (required in production for signing JWTs)
- `FIREBASE_PROJECT_ID`, `FIREBASE_CLIENT_EMAIL`, `FIREBASE_PRIVATE_KEY`, `FIREBASE_API_KEY` (optional; omit for in-memory sandbox mode)
- `GOOGLE_SAFE_BROWSING_API_KEY` (optional)
- `VIRUSTOTAL_API_KEY` (optional)
- `CEREBRAS_API_KEY`, `CEREBRAS_MODEL` (optional)
- `OPENROUTER_API_KEY`, `OPENROUTER_MODEL` (optional)

### 2. Start the Backend Server

```bash
cd backend
npm start
```

The backend runs at `http://localhost:5000`.

### 3. Start the Frontend Static Server

In a separate terminal from the repository root:

```bash
cd frontend
python -m http.server 5500
```

Open `http://localhost:5500` in your browser. (`frontend/assets/js/config.js` automatically targets `http://localhost:5000` when running on `localhost` or `127.0.0.1`.)

---

## Running Tests

From `backend/`:

```bash
npm test
```

This runs:
- `node services/testRiskEngine.js` (Risk Engine unit tests)
- `node services/testRegression.js` (CORS, `/scan`, `/api/health`, `/api/echo`, Firestore error-handling & frontend contract regression tests)
- `node services/testAiProvider.js` (AI provider priority & fallback unit tests)

---

## API Endpoints

- **Health & Diagnostics:**
  - `GET /health`
  - `GET /api/health`
  - `POST /api/echo`
- **Authentication & User:**
  - `POST /auth/signup`
  - `POST /auth/login`
  - `POST /auth/google`
  - `POST /auth/logout`
  - `GET /user/profile` (JWT required)
- **Scanning & History:**
  - `POST /scan` (optional JWT via soft auth)
  - `GET /scans` (JWT required)
- **Scam Reports:**
  - `POST /report` (JWT required)
  - `GET /reports` (JWT required)
- **Admin / Police SOC (`Admin` or `Police` role JWT required):**
  - `GET /admin/dashboard`, `GET /admin/users`, `GET /admin/reports`, `GET /admin/scans`
  - `GET /admin/stats`, `GET /admin/analytics`, `GET /admin/map`, `GET /admin/activity`
  - `POST /admin/block`, `PUT /admin/report/:id`, `DELETE /admin/report/:id`, `PUT /admin/user/:id/role`

---

## Deployment Preparation (Separate Frontend & Backend)

- **Backend (e.g., Render):** Set root directory to `backend`, build command `npm install`, start command `npm start`, and configure all environment variables (including a strong `JWT_SECRET` and `NODE_ENV=production`).
- **Frontend (e.g., Vercel):** Set root directory to `frontend` (static hosting, no build command). Ensure `frontend/assets/js/config.js` points to your deployed backend URL and that your frontend origin is included in `allowedOrigins` in `backend/server.js`.

---

## Security Notes & Known Limitations

- **API Keys & `.env`:** Never commit `backend/.env` or service account JSON files. All third-party API keys remain strictly server-side in `backend/`.
- **Threat Score Interpretation:** A low risk score (`0–20`) indicates no threats were matched by the available signals; it is not an absolute guarantee of safety, especially when external providers are unavailable or running in sandbox mode.
- **Demo Role Assignment:** `authController.js` assigns `Admin` or `Police` roles during signup if the email contains `admin` or `police` to facilitate project demonstrations; restrict this before public production use.
- **PWA Icons:** `frontend/manifest.json` references `assets/js/icon-192.png` and `assets/js/icon-512.png`, which are not yet present in `frontend/assets/js/`.
