# KvaultX — Encrypted Password Vault & Security Management System

#### Video Demo: https://youtu.be/S3XRothPDoY
#### Live Web Application: https://kvaultx.onrender.com
#### GitHub Repository: https://github.com/Khan-AFarooque/kvaultx

---

## 1. Overview & Project Description

**KvaultX** is a web-based password manager and security incident management system using **server-side AES-256-CBC encryption at rest**, built to help users prevent **credential reuse, weak password storage, and unauthorized account takeovers.**

KvaultX encrypts stored vault items—including website logins, card PINs, and secure notes—at rest using **server-side AES-256-CBC encryption** with a unique 16-byte random initialization vector (IV) per entry before persistence in MongoDB. *(Note: This is currently server-side encryption at rest, not a client-side zero-knowledge architecture.)*

The server stores encrypted ciphertext blobs and IVs managed via a protected server-side `ENCRYPTION_KEY`, while user master passwords are salted and hashed with Bcrypt.

Beyond standard credential storage (Create, Read, Update, Delete), KvaultX implements an innovative **1-Click Security Emergency Incident Response Protocol**. Whenever a user logs in or updates their master credentials, an automated security notification is dispatched to their registered email. If an unauthorized intruder accesses the account from another device, the email contains a direct **"🚨 Report & Block Account Immediately"** action link. Triggering this link instantly freezes the account (`isBlocked: true`) and revokes all active JWT authentication sessions across all devices globally within milliseconds.

---

## 2. Technical Stack & Key Architecture

KvaultX is implemented as a full-stack JavaScript application built with modern web technologies:

- **Frontend:** HTML5, Vanilla CSS3 (Custom Glassmorphism & HSL design system), Vanilla JavaScript (ES6+ async/await, Canvas API for real-time security analytics).
- **Backend:** Node.js, Express.js RESTful API framework.
- **Database:** MongoDB Cloud Atlas with Mongoose ODM schema modeling.
- **Authentication & Security:** 
  - Vault Cryptography: Server-Side AES-256-CBC (Node.js `crypto`) with unique per-entry IVs.
  - Password Hashing: Bcrypt with 10 salt rounds.
  - Multi-Factor Authentication (MFA): Email OTPs (10-min expiry), TOTP Authenticator Apps (Google/Authy), and FIDO2/WebAuthn hardware passkeys (Windows Hello / Touch ID).
  - Session Management: Signed JWT Access Tokens (15-min lifespan) & Refresh Tokens (7-day lifespan).
- **Email Delivery Pipeline:** Dual-transport architecture combining a Google Apps Script HTTPS Webhook (Port 443) and Brevo HTTP API for guaranteed primary inbox delivery.

---

## 3. Project Directory Structure & File Explanations

The project repository is structured logically into distinct backend controller layers and frontend user interface modules:

### 📁 Backend Layer (`/backend`)
- **`server.js`**: The main entry point of the backend application. Initializes HTTP servers, connects to MongoDB Cloud Atlas via Mongoose, loads environment variables (`.env`), and listens on specified environment ports.
- **`app.js`**: Express application configuration file. Defines global security middleware (CORS, body-parser, cookie-parser), sets up static asset routing for frontend files, serves custom endpoints for `sitemap.xml` and `robots.txt`, and mounts API routers (`/api/auth` and `/api/vault`).
- **`controllers/authController.js`**: Core authentication and security incident engine. Contains functions for user registration (`register`), login (`login`), email OTP generation (`sendOtpEmail`), master password updates (`changePassword`), domain resolution (`getBaseUrl`), and the emergency account lockdown handler (`reportAndBlockAccount`).
- **`controllers/passwordController.js`**: Manages encrypted vault CRUD operations. Handles saving encrypted vault items (`addPassword`), retrieving user vault lists (`getPasswords`), updating credentials (`updatePassword`), and deleting items (`deletePassword`).
- **`middleware/authMiddleware.js`**: JWT verification middleware. Inspects incoming authorization headers, verifies token signatures, and checks whether the requesting user account has been flagged as blocked (`isBlocked: true`), returning HTTP 403 Forbidden if blocked.
- **`models/user.js`**: Mongoose data schema for user profiles. Stores hashed master passwords, email addresses, MFA settings, `isBlocked` flags, and tokenized `blockToken` values.
- **`models/password.js`**: Mongoose data schema for encrypted vault items. Stores encrypted site names, usernames, encrypted password blobs, and initialization vectors (IVs).
- **`models/session.js`**: Mongoose data schema tracking active device sessions, IP addresses, user-agent strings, and JWT refresh tokens.
- **`routes/authRoutes.js` & `routes/passwordRoutes.js`**: Express router definitions mapping API endpoints to controller handlers.

### 📁 Frontend Layer (`/frontend`)
- **`pages/login.html` & `login.css`**: The main authentication portal featuring a glowing glassmorphism login card, master password input, and multi-factor selection options.
- **`pages/signup.html` & `signup.css`**: User account registration interface with real-time password strength indicators and email verification input fields.
- **`pages/dashboard.html` & `css/dashboard.css`**: The primary user workspace featuring a two-tab interface:
  - **Overview Tab:** Houses the real-time HTML5 Canvas Vault Health Donut Chart (visualizing Strong, Moderate, and Weak entry counts), Quick Stats, and the Quick Note card with a Three-Dots options menu.
  - **Vault Tab:** Renders the encrypted credential vault table, search filtering, "Fix with AI" 32-character password generator, and credential add/edit/delete modals.
- **`js/dashboard.js`**: Main client-side logic driving the dashboard UI. Computes vault health breakdown metrics, draws the interactive Canvas Donut Chart, handles tab switching, and executes client-side AES-256 decryption.
- **`pages/report-login.html`**: Dedicated incident response web page. Parses tokenized URL parameters from emergency security email links, communicates with backend `/report-block` endpoints, and displays instant account freeze confirmation feedback to users.
- **`pages/privacy.html` & `pages/terms.html`**: Production-grade SaaS legal portals detailing server-side AES-256-CBC encryption, data privacy standards, and security incident procedures.
- **`sitemap.xml` & `robots.txt`**: Standard search engine optimization files configured for Google Search Console indexing.

---

## 4. Key Engineering & Design Decisions

### A. Server-Side AES-256-CBC Encryption at Rest
KVaultX currently performs AES-256-CBC encryption and decryption on the application server (`backend/utils/encryption.js`) using a server-managed `ENCRYPTION_KEY` and a unique 16-byte random IV per vault item. This protects stored credentials at rest in MongoDB while preserving backward compatibility, though it is not a client-side zero-knowledge architecture.

### B. Dual-Transport HTTPS Email Pipeline (Port 443)
Cloud hosting platforms (such as Render) restrict raw outbound SMTP traffic on standard email ports (25, 465, 587) to prevent spam. To resolve this without sacrificing email reliability, I designed a multi-transport email dispatcher in `authController.js`. It routes verification OTPs and security alerts over HTTPS (Port 443) via a custom Google Apps Script webhook and Brevo HTTP API, achieving 100% inbox delivery without triggering DMARC or spam filters.

### C. 1-Click Instant Emergency Lockdown & Global Session Revocation
A major design challenge in password security is protecting compromised users who cannot log in to change their credentials in time. I designed the `reportAndBlockAccount` endpoint to execute an atomic database operation: setting `isBlocked: true` on the User document while simultaneously invoking `Session.deleteMany({ user: userId })`. This immediately invalidates all active JWT refresh tokens globally across all devices, booting unauthorized intruders off the system in real time.

---

## 5. Summary of Achievements & Future Work

KvaultX successfully demonstrates an end-to-end, production-deployed cybersecurity solution that exceeds standard password manager implementations. Future enhancements planned for the platform include:
- Native mobile application builds (iOS & Android) and browser extension autofill plugins.
- Offline read-only vault caching using encrypted LocalStorage sync.
- Self-service emergency recovery codes for master password resets.

---

*Built with passion for Cybersecurity & Web Engineering.*
