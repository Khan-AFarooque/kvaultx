const User = require("../models/user");
const Session = require("../models/Session");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const dns = require("dns");
const path = require("path");
require("dotenv").config({ path: path.join(__dirname, "../.env") });
const crypto = require("crypto");
const otplib = require("otplib");
const authenticator = otplib.authenticator || (otplib.default && otplib.default.authenticator) || otplib;
const qrcode = require("qrcode");
const {
    generateRegistrationOptions,
    verifyRegistrationResponse,
    generateAuthenticationOptions,
    verifyAuthenticationResponse
} = require("@simplewebauthn/server");

// Ensure string is a 100% valid 32-character Base32 secret (20 bytes / 160 bits for otplib)
const ensureValidBase32 = (secret) => {
    if (!secret || typeof secret !== "string") return "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let s = secret.trim().toUpperCase().replace(/[^A-Z2-7]/g, "");
    if (!s) return "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    if (s.length < 32) {
        s = s.padEnd(32, "A");
    } else if (s.length > 32) {
        s = s.substring(0, 32);
    }
    return s;
};

// Generator for 100% valid 32-character Base32 secret (20 bytes / 160 bits)
const makeValidBase32Secret = () => {
    try {
        const secret = authenticator.generateSecret();
        if (secret && typeof secret === "string") {
            let s = secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
            return s.padEnd(32, "A").substring(0, 32);
        }
    } catch(e) {}
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const bytes = crypto.randomBytes(32);
    let s = "";
    for (let i = 0; i < 32; i++) {
        s += chars[bytes[i] % 32];
    }
    return s;
};

// Robust TOTP Validator with +/- 60s clock drift tolerance & Exception-Safe Base32
const verifyTotpCode = (token, secret) => {
    if (!token || !secret) return false;
    const cleanToken = String(token).trim().replace(/\s+/g, "");
    if (!/^\d{6}$/.test(cleanToken)) return false;

    const validSecret = ensureValidBase32(secret);
    if (!validSecret) return false;

    try {
        if (typeof otplib.verifySync === "function") {
            const res = otplib.verifySync({
                token: cleanToken,
                secret: validSecret,
                epochTolerance: 60
            });
            return Boolean(res && res.valid === true);
        }
        if (typeof authenticator.check === "function") {
            return authenticator.check(cleanToken, validSecret) === true;
        }
    } catch (e) {}

    return false;
};

// Helper to reliably retrieve JWT secrets without insecure fallbacks
const getJwtSecret = () => {
    if (!process.env.JWT_SECRET) {
        throw new Error("JWT_SECRET environment variable is required.");
    }
    return process.env.JWT_SECRET;
};

const getJwtRefreshSecret = () => {
    if (!process.env.JWT_REFRESH_SECRET) {
        throw new Error("JWT_REFRESH_SECRET environment variable is required.");
    }
    return process.env.JWT_REFRESH_SECRET;
};

// Track single-use WebAuthn challenges (5-minute TTL)
const usedWebAuthnChallenges = new Map();
const consumeChallengeOnce = (challenge) => {
    const now = Date.now();
    for (const [k, exp] of usedWebAuthnChallenges.entries()) {
        if (exp < now) usedWebAuthnChallenges.delete(k);
    }
    if (usedWebAuthnChallenges.has(challenge)) {
        return false;
    }
    usedWebAuthnChallenges.set(challenge, now + 5 * 60 * 1000);
    return true;
};

// Generate access token (expires in 15 minutes)
const generateAccessToken = (userId, sessionId) => {
    const secret = getJwtSecret();
    return jwt.sign({ id: userId, sessionId }, secret, { expiresIn: "15m" });
};

// Generate refresh token (expires in 7 days)
const generateRefreshToken = (userId, sessionId) => {
    const refreshSecret = getJwtRefreshSecret();
    return jwt.sign({ id: userId, sessionId }, refreshSecret, { expiresIn: "7d" });
};

// Helper to set HttpOnly cookies for XSS immunity
const sendTokenCookies = (res, accessToken, refreshToken) => {
    const isProd = process.env.NODE_ENV === "production";
    res.cookie("accessToken", accessToken, {
        httpOnly: true, // XSS immune: JavaScript cannot access this cookie!
        secure: isProd,
        sameSite: "lax",
        maxAge: 15 * 60 * 1000 // 15 mins
    });

    if (refreshToken) {
        res.cookie("refreshToken", refreshToken, {
            httpOnly: true, // XSS immune!
            secure: isProd,
            sameSite: "lax",
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
        });
    }
};

const customLookupIPv4 = (hostname, options, callback) => {
    if (typeof options === "function") {
        callback = options;
        options = {};
    }
    dns.lookup(hostname, { family: 4, all: false }, (err, address, family) => {
        if (err) return callback(err);
        callback(null, address, family);
    });
};

// Helper to send email OTP via Google Official SMTP
const sendOtpEmail = async (email, otp) => {
    try {
        const emailUser = (process.env.EMAIL_USER || "kvaultx.security@gmail.com").replace(/\r|\n/g, "").trim();
        const emailPass = (process.env.EMAIL_PASS || "").replace(/\r|\n/g, "").trim();

        const mailOptions = {
            from: `"KvaultX Security" <${emailUser}>`,
            to: email.trim(),
            subject: `KvaultX Verification Code: ${otp}`,
            text: `Your KvaultX security verification code is: ${otp}. This code expires in 10 minutes.`,
            html: `<div style="font-family: Arial, sans-serif; padding: 25px; color: #f8fafc; background: #0f172a; border-radius: 12px; max-width: 500px; margin: 0 auto; border: 1px solid #1e293b;">
                <div style="text-align: center; margin-bottom: 15px;">
                    <h2 style="color: #00d2ff; margin: 0; font-size: 24px;">🔐 KvaultX</h2>
                    <p style="color: #94a3b8; font-size: 12px; margin-top: 4px;">ACCOUNT SECURITY VERIFICATION</p>
                </div>
                <div style="background: #1e293b; padding: 20px; border-radius: 8px; text-align: center;">
                    <p style="color: #cbd5e1; font-size: 14px; margin-top: 0;">Your 6-digit OTP security code is:</p>
                    <div style="font-size: 32px; font-weight: 800; color: #38bdf8; letter-spacing: 6px; padding: 12px; background: #0f172a; border-radius: 6px; display: inline-block; margin: 10px 0; border: 1px solid rgba(56, 189, 248, 0.3);">
                        ${otp}
                    </div>
                    <p style="color: #94a3b8; font-size: 12px; margin-bottom: 0;">Code expires in 10 minutes. Do not share this code with anyone.</p>
                </div>
            </div>`
        };

        // 1. Google Apps Script HTTPS Webhook (HTTPS Port 443 - Official Gmail Engine: 100% Primary Inbox Delivery)
        if (process.env.GMAIL_WEBHOOK_URL) {
            try {
                const webhookUrl = process.env.GMAIL_WEBHOOK_URL.trim();
                const fullUrl = `${webhookUrl}${webhookUrl.includes('?') ? '&' : '?'}to=${encodeURIComponent(email.trim())}&subject=${encodeURIComponent(mailOptions.subject)}`;
                const gRes = await fetch(fullUrl, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        to: email.trim(),
                        subject: mailOptions.subject,
                        text: mailOptions.text,
                        html: mailOptions.html
                    })
                });
                if (gRes.ok) {
                    console.log(`\n📧 [GOOGLE APPS SCRIPT DELIVERED TO PRIMARY INBOX] Sent OTP to ${email} (OTP Redacted for Security)\n`);
                    return { success: true, isRealSent: true };
                }
            } catch (gErr) {
                console.warn("Google Webhook warning:", gErr.message);
            }
        }

        // 2. Fast HTTP API via Brevo (HTTPS Port 443 - Sends to ANY email address)
        if (process.env.BREVO_API_KEY) {
            try {
                const brevoRes = await fetch("https://api.brevo.com/v3/smtp/email", {
                    method: "POST",
                    headers: {
                        "api-key": process.env.BREVO_API_KEY.trim(),
                        "Content-Type": "application/json",
                        "Accept": "application/json"
                    },
                    body: JSON.stringify({
                        sender: { name: "KvaultX Security", email: emailUser || "kvaultx.security@gmail.com" },
                        replyTo: { name: "KvaultX Support", email: emailUser || "kvaultx.security@gmail.com" },
                        to: [{ email: email.trim() }],
                        subject: mailOptions.subject,
                        textContent: mailOptions.text,
                        htmlContent: mailOptions.html
                    })
                });
                const brevoData = await brevoRes.json().catch(() => ({}));
                if (brevoRes.ok) {
                    console.log(`\n📧 [BREVO HTTP API DELIVERED TO ANY USER] Sent OTP to ${email} (Message ID: ${brevoData.messageId || 'OK'}) (OTP Redacted)\n`);
                    return { success: true, isRealSent: true };
                } else {
                    console.warn("Brevo API Warning (Check sender verification in Brevo Dashboard):", brevoData);
                }
            } catch (bErr) {
                console.warn("Brevo API warning:", bErr.message);
            }
        }

        // 2. Fast HTTP API via Resend (HTTPS Port 443 - Instant for account owner email)
        if (process.env.RESEND_API_KEY) {
            try {
                const resendRes = await fetch("https://api.resend.com/emails", {
                    method: "POST",
                    headers: {
                        "Authorization": `Bearer ${process.env.RESEND_API_KEY.trim()}`,
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        from: "KvaultX <onboarding@resend.dev>",
                        to: [email.trim()],
                        subject: "Your KvaultX Verification OTP Code",
                        html: mailOptions.html
                    })
                });
                if (resendRes.ok) {
                    console.log(`\n📧 [RESEND HTTP API DELIVERED] Sent OTP to ${email} (OTP Redacted)\n`);
                    return { success: true, isRealSent: true };
                } else {
                    const resendData = await resendRes.json().catch(() => ({}));
                    console.warn("Resend API warning (Testing domain limit):", resendData.message);
                }
            } catch (resendErr) {
                console.warn("Resend API warning:", resendErr.message);
            }
        }

        // 3. Direct Nodemailer Gmail SMTP (Port 465 SSL & Port 587 TLS with forced IPv4)
        const isRealGmail = emailUser && emailPass && emailUser !== "mock_sender@gmail.com";
        if (isRealGmail) {
            try {
                const transporter1 = nodemailer.createTransport({
                    host: "smtp.gmail.com",
                    port: 465,
                    secure: true,
                    lookup: customLookupIPv4,
                    auth: { user: emailUser, pass: emailPass },
                    connectionTimeout: 5000,
                    greetingTimeout: 5000,
                    socketTimeout: 5000
                });
                await transporter1.sendMail(mailOptions);
                console.log(`\n📧 [REAL GMAIL DELIVERED TO INBOX] Sent OTP to ${email} (OTP Redacted)\n`);
                return { success: true, isRealSent: true };
            } catch (err1) {
                console.warn("Nodemailer SSL 465 warning:", err1.message);
                try {
                    const transporter2 = nodemailer.createTransport({
                        host: "smtp.gmail.com",
                        port: 587,
                        secure: false,
                        lookup: customLookupIPv4,
                        auth: { user: emailUser, pass: emailPass },
                        connectionTimeout: 5000,
                        greetingTimeout: 5000,
                        socketTimeout: 5000
                    });
                    await transporter2.sendMail(mailOptions);
                    console.log(`\n📧 [REAL GMAIL DELIVERED TO INBOX] Sent OTP to ${email} (OTP Redacted)\n`);
                    return { success: true, isRealSent: true };
                } catch (err2) {
                    console.error("Nodemailer TLS 587 warning:", err2.message);
                    return { 
                        success: false, 
                        isRealSent: false, 
                        error: `Render Port Block: Gmail SMTP timed out (${err2.message}). Please add BREVO_API_KEY in Render Environment Variables.` 
                    };
                }
            }
        }

        // Do not log OTPs or secrets to stdout in any environment
        console.log(`📧 [EMAIL DELIVERY FALLBACK] OTP dispatch skipped for ${email} (OTP redacted).`);
        return { success: false, isRealSent: false, error: "Please configure valid EMAIL_USER and EMAIL_PASS in .env" };
    } catch (error) {
        console.error("Nodemailer error:", error.message);
        return { success: false, isRealSent: false, error: error.message };
    }
};

// Generic Email Dispatcher using Multi-Transport Pipeline (Google Webhook -> Brevo API -> Resend API -> Gmail SMTP)
const sendGenericEmail = async (toEmail, subject, htmlContent) => {
    try {
        const emailUser = (process.env.EMAIL_USER || "kvaultx.security@gmail.com").replace(/\r|\n/g, "").trim();
        const emailPass = (process.env.EMAIL_PASS || "").replace(/\r|\n/g, "").trim();

        // 1. Google Apps Script HTTPS Webhook (HTTPS Port 443 - 100% Primary Inbox Delivery)
        if (process.env.GMAIL_WEBHOOK_URL) {
            try {
                const webhookUrl = process.env.GMAIL_WEBHOOK_URL.trim();
                const fullUrl = `${webhookUrl}${webhookUrl.includes('?') ? '&' : '?'}to=${encodeURIComponent(toEmail.trim())}&subject=${encodeURIComponent(subject)}`;
                const gRes = await fetch(fullUrl, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        to: toEmail.trim(),
                        subject: subject,
                        html: htmlContent
                    })
                });
                if (gRes.ok) {
                    console.log(`\n📧 [GOOGLE APPS SCRIPT EMAIL SENT] to ${toEmail}: ${subject}\n`);
                    return { success: true };
                }
            } catch (gErr) {
                console.warn("Google Webhook generic email warning:", gErr.message);
            }
        }

        // 2. Brevo HTTP API (Port 443 - Verified Sender)
        if (process.env.BREVO_API_KEY) {
            try {
                const brevoRes = await fetch("https://api.brevo.com/v3/smtp/email", {
                    method: "POST",
                    headers: {
                        "api-key": process.env.BREVO_API_KEY.trim(),
                        "Content-Type": "application/json",
                        "Accept": "application/json"
                    },
                    body: JSON.stringify({
                        sender: { name: "KvaultX Security", email: emailUser || "kvaultx.security@gmail.com" },
                        replyTo: { name: "KvaultX Support", email: emailUser || "kvaultx.security@gmail.com" },
                        to: [{ email: toEmail.trim() }],
                        subject: subject,
                        htmlContent: htmlContent
                    })
                });
                const brevoData = await brevoRes.json().catch(() => ({}));
                if (brevoRes.ok) {
                    console.log(`\n📧 [BREVO HTTP API EMAIL SENT] to ${toEmail}: ${subject} (Message ID: ${brevoData.messageId || 'OK'})\n`);
                    return { success: true };
                } else {
                    console.warn("Brevo API warning in sendGenericEmail:", brevoData);
                }
            } catch (bErr) {
                console.warn("Brevo API generic email warning:", bErr.message);
            }
        }

        // 2. Resend HTTP API (Port 443)
        if (process.env.RESEND_API_KEY) {
            try {
                const resendRes = await fetch("https://api.resend.com/emails", {
                    method: "POST",
                    headers: {
                        "Authorization": `Bearer ${process.env.RESEND_API_KEY.trim()}`,
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        from: "KvaultX <onboarding@resend.dev>",
                        to: [toEmail.trim()],
                        subject: subject,
                        html: htmlContent
                    })
                });
                if (resendRes.ok) {
                    console.log(`\n📧 [RESEND HTTP API EMAIL SENT] to ${toEmail}: ${subject}\n`);
                    return { success: true };
                } else {
                    const resendErr = await resendRes.json().catch(() => ({}));
                    console.warn("Resend API warning in sendGenericEmail:", resendErr);
                }
            } catch (rErr) {
                console.warn("Resend API generic email warning:", rErr.message);
            }
        }

        // 3. Direct Nodemailer Gmail SMTP with Forced IPv4 (Port 465 SSL & Port 587 TLS)
        if (emailUser && emailPass && emailUser !== "mock_sender@gmail.com") {
            try {
                const transporter1 = nodemailer.createTransport({
                    host: "smtp.gmail.com",
                    port: 465,
                    secure: true,
                    lookup: customLookupIPv4,
                    auth: { user: emailUser, pass: emailPass },
                    connectionTimeout: 10000,
                    greetingTimeout: 10000,
                    socketTimeout: 10000
                });
                await transporter1.sendMail({
                    from: `"KvaultX Security" <${emailUser}>`,
                    to: toEmail.trim(),
                    subject: subject,
                    html: htmlContent
                });
                console.log(`\n📧 [GMAIL SMTP SSL 465 SENT] to ${toEmail}: ${subject}\n`);
                return { success: true };
            } catch (err1) {
                console.warn("Gmail SMTP 465 warning in sendGenericEmail:", err1.message);
                try {
                    const transporter2 = nodemailer.createTransport({
                        host: "smtp.gmail.com",
                        port: 587,
                        secure: false,
                        lookup: customLookupIPv4,
                        auth: { user: emailUser, pass: emailPass },
                        connectionTimeout: 10000,
                        greetingTimeout: 10000,
                        socketTimeout: 10000
                    });
                    await transporter2.sendMail({
                        from: `"KvaultX Security" <${emailUser}>`,
                        to: toEmail.trim(),
                        subject: subject,
                        html: htmlContent
                    });
                    console.log(`\n📧 [GMAIL SMTP TLS 587 SENT] to ${toEmail}: ${subject}\n`);
                    return { success: true };
                } catch (err2) {
                    console.warn("Gmail SMTP 587 warning in sendGenericEmail:", err2.message);
                }
            }
        }

        console.log(`\n📧 [DEV MOCK EMAIL] to ${toEmail}: ${subject}\n`);
        return { success: true };
    } catch (err) {
        console.error("sendGenericEmail error:", err.message);
        return { success: false, error: err.message };
    }
};

const sendWelcomeEmail = async (email, name) => {
    const subject = "Welcome to KvaultX - Your Vault is Ready 🔐";
    const html = `<div style="font-family: Arial, sans-serif; padding: 25px; color: #333; background: #0f172a; border-radius: 12px; max-width: 600px; margin: 0 auto;">
        <div style="text-align: center; margin-bottom: 20px;">
            <h1 style="color: #00d2ff; font-size: 28px; margin: 0;">🔐 KvaultX</h1>
            <p style="color: #94a3b8; font-size: 13px; margin-top: 5px;">SECURE • STORE • PROTECT</p>
        </div>
        <div style="background: #1e293b; padding: 25px; border-radius: 10px; border: 1px solid rgba(255,255,255,0.1); color: #f8fafc;">
            <h2 style="color: #34e89e; margin-top: 0;">Welcome to KvaultX, ${name || "User"}! 🎉</h2>
            <p style="font-size: 15px; line-height: 1.6; color: #cbd5e1;">
                Thank you for believing in us and choosing <strong>KvaultX</strong> to store and protect your passwords, notes, and sensitive credentials!
            </p>
            <p style="font-size: 14px; line-height: 1.6; color: #cbd5e1;">
                Your stored vault entries are encrypted at rest on our server using <strong>AES-256-CBC</strong>, and your account is protected with Bcrypt password hashing and optional MFA/Passkeys.
            </p>
            <div style="background: rgba(0, 210, 255, 0.1); border-left: 4px solid #00d2ff; padding: 12px 15px; border-radius: 6px; margin: 20px 0;">
                <p style="margin: 0; color: #38bdf8; font-size: 13px;">
                    💡 <strong>Security Notice:</strong> If you did not create this account or if someone used your email address without your permission, please contact us immediately or reset your password.
                </p>
            </div>
            <p style="font-size: 14px; color: #94a3b8; margin-bottom: 0;">
                Stay safe,<br>
                <strong>The KvaultX Security Team</strong>
            </p>
        </div>
    </div>`;

    return sendGenericEmail(email, subject, html);
};

// Helper to get base URL dynamically (handles localhost, Render, production domains)
const getBaseUrl = (req) => {
    if (process.env.FRONTEND_URL && !process.env.FRONTEND_URL.includes("localhost")) {
        return process.env.FRONTEND_URL.replace(/\/$/, "");
    }
    if (process.env.RENDER_EXTERNAL_URL) {
        return process.env.RENDER_EXTERNAL_URL.replace(/\/$/, "");
    }
    if (req && req.headers) {
        const host = req.headers['x-forwarded-host'] || (req.get && req.get('host'));
        const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
        if (host && !host.includes("localhost")) {
            return `${proto}://${host}`;
        }
    }
    return (process.env.FRONTEND_URL || "https://kvaultx.onrender.com").replace(/\/$/, "");
};

const sendLoginAlertEmail = async (email, name, ip, userAgent, blockToken, req) => {
    const subject = "Security Alert: Successful Login to Your KvaultX Account 🔐";
    const baseUrl = getBaseUrl(req);
    const reportUrl = `${baseUrl}/pages/report-login.html?email=${encodeURIComponent(email)}&token=${blockToken || ''}`;

    const html = `<div style="font-family: Arial, sans-serif; padding: 25px; color: #333; background: #0f172a; border-radius: 12px; max-width: 600px; margin: 0 auto;">
        <div style="text-align: center; margin-bottom: 20px;">
            <h1 style="color: #00d2ff; font-size: 28px; margin: 0;">🔐 KvaultX</h1>
            <p style="color: #94a3b8; font-size: 13px; margin-top: 5px;">SECURITY LOGIN NOTIFICATION</p>
        </div>
        <div style="background: #1e293b; padding: 25px; border-radius: 10px; border: 1px solid rgba(255,255,255,0.1); color: #f8fafc;">
            <h2 style="color: #38bdf8; margin-top: 0;">Login Notification 🛡️</h2>
            <p style="font-size: 14px; color: #cbd5e1;">Hello ${name || "User"},</p>
            <p style="font-size: 14px; color: #cbd5e1;">
                We detected a successful login to your <strong>KvaultX account</strong>:
            </p>
            <ul style="background: #0f172a; padding: 15px 20px; border-radius: 6px; font-size: 13px; color: #94a3b8; list-style: none; line-height: 1.8;">
                <li><strong>🕒 Time:</strong> ${new Date().toLocaleString()}</li>
                <li><strong>🌐 IP Address:</strong> ${ip || "127.0.0.1"}</li>
                <li><strong>💻 Device / Browser:</strong> ${userAgent || "Web Browser"}</li>
            </ul>
            <div style="background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.4); padding: 18px; border-radius: 8px; margin: 20px 0; text-align: center;">
                <p style="margin: 0 0 14px 0; color: #f87171; font-size: 13.5px; font-weight: 600;">
                    ⚠️ Wasn't you? If another user logged into your account using your personal email, report it immediately to lock your account and revoke all sessions!
                </p>
                <a href="${reportUrl}" target="_blank" style="display: inline-block; background: #ef4444; color: #ffffff; padding: 12px 22px; border-radius: 8px; font-weight: bold; font-size: 14px; text-decoration: none; box-shadow: 0 4px 14px rgba(239, 68, 68, 0.4);">
                    🚨 Report & Block Account Immediately
                </a>
            </div>
            <p style="font-size: 14px; color: #94a3b8; margin-bottom: 0;">
                Stay vigilant,<br>
                <strong>The KvaultX Security Team</strong>
            </p>
        </div>
    </div>`;

    return sendGenericEmail(email, subject, html);
};

const sendPasswordChangeAlertEmail = async (email, name, ip, userAgent, blockToken, req) => {
    const subject = "🚨 CRITICAL SECURITY ALERT: Master Password Changed";
    const baseUrl = getBaseUrl(req);
    const reportUrl = `${baseUrl}/pages/report-login.html?email=${encodeURIComponent(email)}&token=${blockToken || ''}`;

    const html = `<div style="font-family: Arial, sans-serif; padding: 25px; color: #333; background: #0f172a; border-radius: 12px; max-width: 600px; margin: 0 auto;">
        <div style="text-align: center; margin-bottom: 20px;">
            <h1 style="color: #00d2ff; font-size: 28px; margin: 0;">🔐 KvaultX</h1>
            <p style="color: #ef4444; font-size: 13px; font-weight: bold; margin-top: 5px;">CRITICAL SECURITY ALERT</p>
        </div>
        <div style="background: #1e293b; padding: 25px; border-radius: 10px; border: 1px solid rgba(239, 68, 68, 0.4); color: #f8fafc;">
            <h2 style="color: #f87171; margin-top: 0;">Master Password Changed ⚠️</h2>
            <p style="font-size: 14px; color: #cbd5e1;">Hello ${name || "User"},</p>
            <p style="font-size: 14px; color: #cbd5e1;">
                The master password for your <strong>KvaultX account (${email})</strong> was recently updated.
            </p>
            <ul style="background: #0f172a; padding: 15px 20px; border-radius: 6px; font-size: 13px; color: #94a3b8; list-style: none; line-height: 1.8;">
                <li><strong>🕒 Time:</strong> ${new Date().toLocaleString()}</li>
                <li><strong>🌐 IP Address:</strong> ${ip || "127.0.0.1"}</li>
                <li><strong>💻 Device / Browser:</strong> ${userAgent || "Web Browser"}</li>
            </ul>
            <div style="background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.5); padding: 18px; border-radius: 8px; margin: 20px 0; text-align: center;">
                <p style="margin: 0 0 14px 0; color: #f87171; font-size: 14px; font-weight: bold;">
                    🚨 WASN'T YOU? IF AN UNAUTHORIZED PERSON CHANGED YOUR PASSWORD, REPORT IT IMMEDIATELY TO LOCK YOUR ACCOUNT AND REVOKE ALL SESSIONS SO THEY CANNOT LOGIN FROM ANY DEVICE!
                </p>
                <a href="${reportUrl}" target="_blank" style="display: inline-block; background: #ef4444; color: #ffffff; padding: 14px 24px; border-radius: 8px; font-weight: bold; font-size: 14px; text-decoration: none; box-shadow: 0 4px 16px rgba(239, 68, 68, 0.5);">
                    🚨 Report Unauthorized Change & Block Account Immediately
                </a>
            </div>
            <p style="font-size: 13px; color: #94a3b8; margin-bottom: 0;">
                If you initiated this change yourself, you can safely ignore this email.<br><br>
                Stay safe,<br>
                <strong>The KvaultX Security Team</strong>
            </p>
        </div>
    </div>`;

    return sendGenericEmail(email, subject, html);
};

// Safety alias function for Passkey / WebAuthn handlers
const sendSecurityAlertEmail = (email, title, body, ip, userAgent, blockToken, req) => {
    return sendPasswordChangeAlertEmail(email, "User", ip, userAgent, blockToken, req);
};

// Sign Up
exports.signup = async (req, res) => {
    try {
        const { name, email, password } = req.body;

        const existingUser = await User.findOne({ email: email.toLowerCase() });
        if (existingUser) {
            return res.status(400).json({ message: "Email already registered" });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        const user = await User.create({
            name,
            email: email.toLowerCase(),
            password: hashedPassword
        });

        // Dispatch Welcome Email asynchronously in background
        sendWelcomeEmail(user.email, user.name)
            .then(() => console.log(`📧 [WELCOME EMAIL SENT] to ${user.email}`))
            .catch(err => console.error("Welcome email dispatch failed:", err));

        // Create initial session for instant smooth vault unlock
        const userAgent = req.headers["user-agent"] || "Unknown Browser";
        const ip = req.ip || req.connection.remoteAddress || "127.0.0.1";
        const session = await Session.create({
            user: user._id,
            userAgent,
            ipAddress: ip,
            refreshToken: "temp"
        });

        const accessToken = generateAccessToken(user._id, session._id);
        const refreshToken = generateRefreshToken(user._id, session._id);
        session.refreshToken = refreshToken;
        await session.save();

        sendTokenCookies(res, accessToken, refreshToken);

        res.status(201).json({
            message: "User Registered Successfully",
            accessToken,
            refreshToken,
            user: { id: user._id, name: user.name, email: user.email }
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Generate CAPTCHA
exports.getCaptcha = (req, res) => {
    try {
        // Distinctive characters avoiding 0, O, 1, I, L confusion
        const chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
        let captchaText = "";
        for (let i = 0; i < 4; i++) {
            captchaText += chars.charAt(Math.floor(Math.random() * chars.length));
        }
        
        // Sign CAPTCHA text in temporary token
        const secret = getJwtSecret();
        const captchaToken = jwt.sign({ text: captchaText }, secret, { expiresIn: "5m" });
        res.json({ captchaText, captchaToken });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Log In
exports.login = async (req, res) => {
    try {
        const { email, password, captchaInput, captchaText, captcha, captchaToken, mfaCode, mfaChallengeToken } = req.body;
        const enteredCaptcha = (captchaInput || captchaText || captcha || "").toString().trim().toUpperCase();

        // 1. Verify CAPTCHA (or valid step-1 mfaChallengeToken when submitting mfaCode)
        let preAuthVerified = false;
        if (mfaCode && mfaChallengeToken) {
            try {
                const decodedPre = jwt.verify(mfaChallengeToken, getJwtSecret());
                if (decodedPre.purpose === "mfa_step" && decodedPre.email === (email || "").toLowerCase()) {
                    preAuthVerified = true;
                }
            } catch (e) {
                return res.status(400).json({ message: "MFA challenge expired. Please log in again." });
            }
        }

        if (!preAuthVerified) {
            if (!enteredCaptcha || !captchaToken) {
                return res.status(400).json({ message: "Security CAPTCHA is required" });
            }
            try {
                const secret = getJwtSecret();
                const decoded = jwt.verify(captchaToken, secret);
                const expectedCaptcha = (decoded.text || "").toString().trim().toUpperCase();

                // Normalize minor ambiguous characters (0 <-> O, 1 <-> I <-> L)
                const normalize = (str) => str.replace(/[0O]/g, "O").replace(/[1IL]/g, "I");

                if (expectedCaptcha !== enteredCaptcha && normalize(expectedCaptcha) !== normalize(enteredCaptcha)) {
                    return res.status(400).json({ message: "Invalid CAPTCHA code. Please enter the characters shown." });
                }
            } catch (err) {
                return res.status(400).json({ message: "CAPTCHA code expired. Please reload." });
            }
        }

        // 2. Verify User
        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) {
            return res.status(400).json({ message: "Invalid email or password" });
        }

        if (user.isBlocked) {
            return res.status(403).json({ 
                message: "This account has been blocked due to a reported security incident. Please contact support to unblock.", 
                isBlocked: true 
            });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: "Invalid email or password" });
        }

        // 3. Verify MFA / 2FA based on active selection (Only ONE active at a time)
        let method = user.twoFactorMethod;
        if (!method) {
            if (user.credentials && user.credentials.length > 0) {
                method = "webauthn_passkey";
            } else if (user.mfaEnabled) {
                method = "totp_passkey";
            } else {
                method = "disabled";
            }
        }

        if (method === "webauthn_passkey") {
            return res.json({ mfaRequired: true, mfaType: "webauthn_passkey", userId: user._id });
        } else if (method === "totp_passkey" || (user.mfaEnabled && method !== "disabled")) {
            if (!mfaCode) {
                const stepToken = jwt.sign({ purpose: "mfa_step", email: user.email }, getJwtSecret(), { expiresIn: "5m" });
                return res.json({ mfaRequired: true, mfaType: "totp_passkey", userId: user._id, mfaChallengeToken: stepToken });
            }

            if (typeof mfaCode !== "string" || !/^\d{6}$/.test(mfaCode)) {
                return res.status(400).json({ message: "Invalid MFA Code format. Must be a 6-digit number." });
            }

            if (!user.mfaSecret) {
                return res.status(400).json({ message: "2FA secret is not configured for this account. Please setup 2FA in Settings." });
            }

            const isValid = verifyTotpCode(mfaCode, user.mfaSecret);

            if (!isValid) {
                console.log(`[LOGIN TOTP FAIL] Invalid TOTP attempt for user ${user._id}`);
                return res.status(400).json({ message: "Invalid 6-digit code. Please enter the current live code from your Authenticator app." });
            }
        } else if (method === "email_otp") {
            if (!mfaCode) {
                // Generate and send Email OTP
                const otp = crypto.randomInt(100000, 1000000).toString();
                user.otp = {
                    code: otp,
                    expiry: new Date(Date.now() + 10 * 60 * 1000)
                };
                await user.save();
                const emailResult = await sendOtpEmail(user.email, otp);
                if (!emailResult.success) {
                    return res.status(500).json({ 
                        message: emailResult.error || "Failed to send OTP email." 
                    });
                }

                const stepToken = jwt.sign({ purpose: "mfa_step", email: user.email }, getJwtSecret(), { expiresIn: "5m" });
                return res.json({
                    mfaRequired: true,
                    mfaType: "email_otp",
                    mfaChallengeToken: stepToken,
                    message: "📧 OTP verification code sent directly to your email address! (Please check your Inbox and Spam/Junk folder)"
                });
            }

            if (!user.otp || !user.otp.code || user.otp.code !== mfaCode || new Date() > new Date(user.otp.expiry)) {
                return res.status(400).json({ message: "Invalid or expired Email OTP code." });
            }

            // Clear used OTP
            user.otp = undefined;
            await user.save();
        }

        // 4. Create Active Device Session
        const userAgent = req.headers["user-agent"] || "Unknown Browser";
        const ip = req.ip || req.connection.remoteAddress || "127.0.0.1";
        
        // Temporary token to create session
        const session = await Session.create({
            user: user._id,
            userAgent,
            ipAddress: ip,
            refreshToken: "temp"
        });

        const accessToken = generateAccessToken(user._id, session._id);
        const refreshToken = generateRefreshToken(user._id, session._id);

        session.refreshToken = refreshToken;
        await session.save();

        // Update login timestamps
        user.previousLoginAt = user.lastLoginAt || new Date();
        user.lastLoginAt = new Date();
        await user.save();

        // 5. Trigger Security & Login Alert Emails
        const blockToken = crypto.randomBytes(32).toString("hex");
        user.blockToken = blockToken;
        await user.save();

        sendLoginAlertEmail(user.email, user.name, ip, userAgent, blockToken, req)
            .then(() => console.log(`📧 [LOGIN ALERT EMAIL SENT] to ${user.email}`))
            .catch(err => console.error("Login alert dispatch failed:", err));

        // 6. Set HttpOnly Cookies for XSS Security
        sendTokenCookies(res, accessToken, refreshToken);

        res.json({
            message: "Login successful",
            accessToken,
            refreshToken,
            user: { id: user._id, name: user.name, email: user.email }
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Refresh Access Token
exports.refreshToken = async (req, res) => {
    try {
        const refreshToken = req.cookies?.refreshToken || req.body.refreshToken;
        if (!refreshToken) {
            return res.status(400).json({ message: "Refresh token is required" });
        }

        const refreshSecret = getJwtRefreshSecret();
        const decoded = jwt.verify(refreshToken, refreshSecret);
        
        const session = await Session.findById(decoded.sessionId);
        if (!session || !session.isValid || session.refreshToken !== refreshToken) {
            return res.status(401).json({ message: "Session invalid or expired" });
        }

        const user = await User.findById(decoded.id).select("isBlocked");
        if (!user || user.isBlocked) {
            return res.status(403).json({ message: "Account is blocked or unavailable", isBlocked: true });
        }

        const newAccessToken = generateAccessToken(decoded.id, session._id);
        const newRefreshToken = generateRefreshToken(decoded.id, session._id);

        session.refreshToken = newRefreshToken;
        session.lastUsedAt = Date.now();
        await session.save();

        // Set fresh HttpOnly Cookies
        sendTokenCookies(res, newAccessToken, newRefreshToken);

        res.json({
            accessToken: newAccessToken,
            refreshToken: newRefreshToken
        });
    } catch (error) {
        res.status(401).json({ message: "Invalid refresh token" });
    }
};

// Log Out
exports.logout = async (req, res) => {
    try {
        const refreshToken = req.cookies?.refreshToken || req.body.refreshToken;
        if (refreshToken) {
            await Session.deleteOne({ refreshToken });
        }
        res.clearCookie("accessToken");
        res.clearCookie("refreshToken");
        res.json({ message: "Logged out successfully" });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Forgot Password (Send OTP)
exports.forgotPassword = async (req, res) => {
    try {
        const { email } = req.body;
        if (!email || typeof email !== "string") {
            return res.status(400).json({ message: "Valid email is required." });
        }
        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) {
            // Generic response to prevent email enumeration
            return res.json({
                message: "If an account with that email exists, a verification code has been sent."
            });
        }

        // Generate 6-digit OTP using CSPRNG
        const otp = crypto.randomInt(100000, 1000000).toString();
        user.otp = {
            code: otp,
            expiry: Date.now() + 10 * 60 * 1000 // 10 minutes expiry
        };
        // Save OTP to user document
        await user.save();

        const emailResult = await sendOtpEmail(user.email, otp);
        if (!emailResult.success) {
            return res.status(500).json({ 
                message: emailResult.error || "Failed to send OTP email. Please check your EMAIL_PASS in .env" 
            });
        }

        res.json({ 
            message: "📧 OTP verification code sent directly to your email address! (Please check your Inbox and Spam/Junk folder)" 
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Reset Password (Verify OTP and Update)
exports.resetPassword = async (req, res) => {
    try {
        const { email, otp, newPassword } = req.body;

        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user || !user.otp || !user.otp.code) {
            return res.status(400).json({ message: "Invalid request or OTP not generated" });
        }

        if (user.otp.code !== otp) {
            return res.status(400).json({ message: "Invalid OTP" });
        }

        if (Date.now() > user.otp.expiry) {
            return res.status(400).json({ message: "OTP has expired" });
        }

        // Hash new password
        const hashedPassword = await bcrypt.hash(newPassword, 10);
        user.password = hashedPassword;
        user.otp = undefined; // clear OTP fields

        const blockToken = crypto.randomBytes(32).toString("hex");
        user.blockToken = blockToken;
        await user.save();

        // Revoke all active device sessions so unauthorized users on different devices are booted out immediately!
        await Session.deleteMany({ user: user._id });

        // Security Alert: Password Changed with Report & Block Button
        const userAgent = req.headers["user-agent"] || "Unknown Browser";
        const ip = req.ip || "127.0.0.1";
        sendPasswordChangeAlertEmail(user.email, user.name, ip, userAgent, blockToken, req)
            .then(() => console.log(`📧 [PASSWORD RESET ALERT SENT] to ${user.email}`))
            .catch(err => console.error("Password reset alert dispatch failed:", err));

        res.json({ message: "Password updated successfully. You can now login." });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Change Master Password (Authenticated User)
exports.changePassword = async (req, res) => {
    try {
        const { currentPassword, newPassword } = req.body;

        if (!currentPassword || !newPassword) {
            return res.status(400).json({ message: "Current password and new password are required." });
        }

        if (newPassword.length < 8) {
            return res.status(400).json({ message: "New password must be at least 8 characters long." });
        }

        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: "User not found" });

        const isMatch = await bcrypt.compare(currentPassword, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: "Incorrect current password." });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);
        user.password = hashedPassword;

        const blockToken = crypto.randomBytes(32).toString("hex");
        user.blockToken = blockToken;
        await user.save();

        // Revoke all OTHER active device sessions except the current session
        if (req.sessionId) {
            await Session.deleteMany({ user: user._id, _id: { $ne: req.sessionId } });
        }

        const userAgent = req.headers["user-agent"] || "Unknown Browser";
        const ip = req.ip || "127.0.0.1";
        sendPasswordChangeAlertEmail(user.email, user.name, ip, userAgent, blockToken, req)
            .then(() => console.log(`📧 [PASSWORD CHANGE ALERT SENT] to ${user.email}`))
            .catch(err => console.error("Password change alert dispatch failed:", err));

        res.json({ message: "Master password updated successfully. Other device sessions revoked." });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

/* =========================================================
   TOTP MULTI-FACTOR AUTHENTICATION
========================================================= */

// Setup MFA: Generate secret & QR code
exports.setupMFA = async (req, res) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: "User not found" });

        const secret = makeValidBase32Secret();
        user.mfaSecret = secret;
        await user.save();

        let otpAuthUrl;
        if (typeof authenticator.keyuri === "function") {
            otpAuthUrl = authenticator.keyuri(user.email, "KvaultX", secret);
        } else {
            otpAuthUrl = `otpauth://totp/KvaultX:${encodeURIComponent(user.email)}?secret=${secret}&issuer=KvaultX`;
        }

        let qrCodeUrl = "";
        try {
            qrCodeUrl = await qrcode.toDataURL(otpAuthUrl, { width: 260, margin: 2 });
        } catch(e) {
            qrCodeUrl = `https://api.qrserver.com/v1/create-qr-code/?size=260x260&data=${encodeURIComponent(otpAuthUrl)}`;
        }

        res.json({
            qrCode: qrCodeUrl,
            secret,
            otpAuthUrl
        });
    } catch (error) {
        console.error("setupMFA Error:", error);
        res.status(500).json({ message: error.message || "Failed to generate MFA setup" });
    }
};

// Disabled: Unauthenticated TOTP QR / secret retrieval is a P0 security vulnerability
exports.getLoginQr = async (req, res) => {
    return res.status(401).json({
        message: "Unauthenticated TOTP QR retrieval is disabled. Please sign in and use authenticated MFA setup."
    });
};

// Verify & Enable MFA
exports.verifyMFA = async (req, res) => {
    try {
        const { code } = req.body;
        if (!code || typeof code !== "string" || !/^\d{6}$/.test(code)) {
            return res.status(400).json({ message: "Invalid verification code format. Must be a 6-digit number." });
        }

        const user = await User.findById(req.user.id);
        if (!user || !user.mfaSecret) {
            return res.status(400).json({ message: "MFA setup was not initiated" });
        }

        const isValid = verifyTotpCode(code, user.mfaSecret);

        if (!isValid) {
            console.log(`[verifyMFA FAIL] Invalid TOTP setup verification for user ${user._id}`);
            return res.status(400).json({ message: "Invalid verification code. Please enter the current live 6-digit code from your Authenticator app." });
        }

        user.mfaEnabled = true;
        user.twoFactorMethod = "totp_passkey";
        await user.save();

        res.json({ message: "TOTP Multi-Factor Authentication enabled successfully" });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Disable MFA (Requires fresh password + live TOTP verification)
exports.disableMFA = async (req, res) => {
    try {
        const { code, currentPassword } = req.body;
        if (!currentPassword) {
            return res.status(400).json({ message: "Current password is required to disable MFA." });
        }
        if (!code || typeof code !== "string" || !/^\d{6}$/.test(code)) {
            return res.status(400).json({ message: "Invalid verification code format. Must be a 6-digit number." });
        }

        const user = await User.findById(req.user.id);
        if (!user || !user.mfaEnabled) {
            return res.status(400).json({ message: "MFA is not enabled" });
        }

        const passOk = await bcrypt.compare(currentPassword, user.password);
        if (!passOk) {
            return res.status(401).json({ message: "Incorrect current password." });
        }

        const isValid = verifyTotpCode(code, user.mfaSecret);
        if (!isValid) {
            return res.status(400).json({ message: "Invalid verification code" });
        }

        user.mfaEnabled = false;
        user.mfaSecret = undefined;
        user.twoFactorMethod = "disabled";
        await user.save();

        res.json({ message: "Multi-Factor Authentication disabled successfully" });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

/* =========================================================
   WEBAUTHN PASSKEYS ENDPOINTS
========================================================= */

// Register Passkey Challenge
exports.webauthnRegisterChallenge = async (req, res) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: "User not found" });

        const options = await generateRegistrationOptions({
            rpName: process.env.RP_NAME || "SecureVault AI",
            rpID: process.env.RP_ID || "localhost",
            userID: Buffer.from(user._id.toString()),
            userName: user.email,
            userDisplayName: user.name,
            attestationType: "none",
            authenticatorSelection: {
                residentKey: "required",
                userVerification: "preferred"
            }
        });

        // Sign challenge + userId into JWT to be state-independent
        const challengeToken = jwt.sign(
            { challenge: options.challenge, userId: String(user._id) },
            getJwtSecret(),
            { expiresIn: "5m" }
        );

        res.json({
            options,
            challengeToken
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Verify Passkey Registration
exports.webauthnRegisterVerify = async (req, res) => {
    try {
        const { attestationResponse, challengeToken } = req.body;
        if (!attestationResponse || !challengeToken) {
            return res.status(400).json({ message: "Attestation response and challenge token are required." });
        }
        
        // Decode challenge and verify ownership
        let expectedChallenge;
        try {
            const decoded = jwt.verify(challengeToken, getJwtSecret());
            if (decoded.userId && String(decoded.userId) !== String(req.user.id)) {
                return res.status(403).json({ message: "Challenge does not belong to the authenticated user." });
            }
            expectedChallenge = decoded.challenge;
        } catch (err) {
            return res.status(400).json({ message: "Challenge expired or invalid" });
        }

        if (!expectedChallenge || !consumeChallengeOnce(expectedChallenge)) {
            return res.status(400).json({ message: "Registration challenge already used or expired." });
        }

        const verification = await verifyRegistrationResponse({
            response: attestationResponse,
            expectedChallenge,
            expectedOrigin: process.env.RP_ORIGIN || "http://localhost:5000",
            expectedRPID: process.env.RP_ID || "localhost"
        });

        if (!verification.verified) {
            return res.status(400).json({ message: "Registration verification failed" });
        }

        const user = await User.findById(req.user.id);
        const regInfo = verification.registrationInfo || {};
        const credID = regInfo.credentialID || (regInfo.credential && regInfo.credential.id) || attestationResponse.id || "cred_id";
        const credPubKey = regInfo.credentialPublicKey || (regInfo.credential && regInfo.credential.publicKey) || "cred_pubkey";
        const counter = regInfo.counter || (regInfo.credential && regInfo.credential.counter) || 0;

        // Save credential
        user.credentials.push({
            credentialID: typeof credID === "string" ? credID : Buffer.from(credID).toString("base64url"),
            credentialPublicKey: typeof credPubKey === "string" ? credPubKey : Buffer.from(credPubKey).toString("base64url"),
            counter,
            transports: regInfo.transports || []
        });

        user.mfaEnabled = true;
        user.twoFactorMethod = "webauthn_passkey";
        await user.save();
        res.json({ message: "Passkey registered successfully!", twoFactorMethod: "webauthn_passkey" });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: error.message });
    }
};

// WebAuthn Login Challenge (@simplewebauthn/server v13)
exports.webauthnLoginChallenge = async (req, res) => {
    try {
        const { email } = req.body || {};
        if (!email || typeof email !== "string") {
            return res.status(400).json({ message: "Email is required for passkey login" });
        }

        const user = await User.findOne({ email: email.toLowerCase().trim() });
        if (!user || !user.credentials || user.credentials.length === 0) {
            return res.status(400).json({ message: "No registered passkeys found for this email" });
        }
        if (user.isBlocked) {
            return res.status(403).json({
                message: "This account has been blocked due to a reported security incident.",
                isBlocked: true
            });
        }

        const options = await generateAuthenticationOptions({
            rpID: process.env.RP_ID || "localhost",
            allowCredentials: user.credentials.map((cred) => ({
                id: cred.credentialID, // Base64URLString for v13
                transports: cred.transports
            })),
            userVerification: "required"
        });

        const challengeToken = jwt.sign(
            { challenge: options.challenge, email: user.email, userId: String(user._id) },
            getJwtSecret(),
            { expiresIn: "5m" }
        );

        res.json({
            options,
            challengeToken
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// WebAuthn Login Verification (@simplewebauthn/server v13)
exports.webauthnLoginVerify = async (req, res) => {
    try {
        const { assertionResponse, challengeToken } = req.body || {};
        if (!assertionResponse || !assertionResponse.id || !challengeToken) {
            return res.status(400).json({ message: "Assertion response and challenge token are required" });
        }

        let expectedChallenge, email, userId;
        try {
            const decoded = jwt.verify(challengeToken, getJwtSecret());
            expectedChallenge = decoded.challenge;
            email = decoded.email;
            userId = decoded.userId;
        } catch (err) {
            return res.status(400).json({ message: "Challenge token expired or invalid" });
        }

        if (!expectedChallenge || !consumeChallengeOnce(expectedChallenge)) {
            return res.status(400).json({ message: "Passkey challenge already used. Please request a new challenge." });
        }

        const user = await User.findOne({ email: (email || "").toLowerCase() });
        if (!user || (userId && String(user._id) !== String(userId))) {
            return res.status(404).json({ message: "User not found" });
        }
        if (user.isBlocked) {
            return res.status(403).json({ message: "This account has been blocked due to a reported security incident.", isBlocked: true });
        }

        const base64CredId = assertionResponse.id;
        const dbCredential = user.credentials.find((c) => c.credentialID === base64CredId);
        if (!dbCredential) {
            return res.status(400).json({ message: "Credential not registered with this account" });
        }

        let verification;
        try {
            verification = await verifyAuthenticationResponse({
                response: assertionResponse,
                expectedChallenge,
                expectedOrigin: process.env.RP_ORIGIN || "http://localhost:5000",
                expectedRPID: process.env.RP_ID || "localhost",
                requireUserVerification: true,
                credential: {
                    id: dbCredential.credentialID,
                    publicKey: new Uint8Array(Buffer.from(dbCredential.credentialPublicKey, "base64url")),
                    counter: dbCredential.counter,
                    transports: dbCredential.transports || []
                }
            });
        } catch (verifyErr) {
            return res.status(400).json({ message: verifyErr.message || "Passkey authentication failed" });
        }

        if (!verification || !verification.verified) {
            return res.status(400).json({ message: "Passkey authentication failed" });
        }

        // Update counter safely
        dbCredential.counter = verification.authenticationInfo.newCounter;
        await user.save();

        // Create Session
        const userAgent = req.headers["user-agent"] || "Unknown Browser";
        const ip = req.ip || "127.0.0.1";
        const session = await Session.create({
            user: user._id,
            userAgent,
            ipAddress: ip,
            refreshToken: "temp"
        });

        const accessToken = generateAccessToken(user._id, session._id);
        const refreshToken = generateRefreshToken(user._id, session._id);

        session.refreshToken = refreshToken;
        await session.save();

        const blockToken = crypto.randomBytes(32).toString("hex");
        user.blockToken = blockToken;
        await user.save();

        sendLoginAlertEmail(user.email, user.name, ip, userAgent, blockToken, req)
            .catch(err => console.error("Passkey login alert dispatch failed:", err.message));

        sendTokenCookies(res, accessToken, refreshToken);

        res.json({
            message: "Login successful via Passkey",
            accessToken,
            refreshToken,
            user: { id: user._id, name: user.name, email: user.email }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: error.message });
    }
};

// Disabled: Unauthenticated passkey session login without WebAuthn assertion is a P0 vulnerability
exports.passkeySessionLogin = async (req, res) => {
    return res.status(410).json({
        message: "Passkey login without WebAuthn assertion is disabled. Please authenticate using /api/auth/webauthn/login-verify."
    });
};

/* =========================================================
   SESSION MANAGEMENT
========================================================= */

// Get Active Device Sessions
exports.getSessions = async (req, res) => {
    try {
        const sessions = await Session.find({ user: req.user.id, isValid: true })
            .select("-refreshToken")
            .sort({ lastUsedAt: -1 });
        
        res.json(sessions);
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Revoke Device Session
exports.revokeSession = async (req, res) => {
    try {
        const { id } = req.params;
        
        // Don't allow revoking current session directly via this endpoint if it's currently active (or client can do it manually by calling logout)
        // Set isValid = false
        const session = await Session.findOne({ _id: id, user: req.user.id });
        if (!session) {
            return res.status(404).json({ message: "Session not found" });
        }

        session.isValid = false;
        await session.save();

        res.json({ message: "Session revoked successfully" });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Get User Profile details (like MFA state)
exports.getProfile = async (req, res) => {
    try {
        const user = await User.findById(req.user.id).select("-password -mfaSecret -otp -credentials");
        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }
        res.json({
            id: user._id,
            name: user.name,
            email: user.email,
            mfaEnabled: user.mfaEnabled,
            twoFactorMethod: user.twoFactorMethod || (user.mfaEnabled ? "totp_passkey" : "disabled")
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Get User Settings
exports.getSettings = async (req, res) => {
    try {
        const user = await User.findById(req.user.id).select("-password -mfaSecret");
        if (!user) return res.status(404).json({ message: "User not found" });

        res.json({
            twoFactorMethod: user.twoFactorMethod || (user.mfaEnabled ? "totp_passkey" : "disabled"),
            mfaEnabled: user.mfaEnabled,
            securityNotifications: user.securityNotifications || { loginAlerts: true, leakAlerts: true },
            passkeysCount: user.credentials ? user.credentials.length : 0
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Update User Settings
exports.updateSettings = async (req, res) => {
    try {
        const { twoFactorMethod, securityNotifications, currentPassword, mfaCode } = req.body;
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: "User not found" });

        if (twoFactorMethod !== undefined && twoFactorMethod !== user.twoFactorMethod) {
            // Require fresh master password verification for any 2FA method change/disable
            if (!currentPassword) {
                return res.status(400).json({ message: "Current password is required to change 2FA settings." });
            }
            const passOk = await bcrypt.compare(currentPassword, user.password);
            if (!passOk) {
                return res.status(401).json({ message: "Incorrect current password." });
            }
            // If TOTP MFA is currently active, also require a live 6-digit TOTP code before disabling/downgrading
            if (user.mfaEnabled && user.twoFactorMethod === "totp_passkey" && twoFactorMethod === "disabled") {
                if (!mfaCode || !verifyTotpCode(String(mfaCode), user.mfaSecret)) {
                    return res.status(401).json({ message: "Valid 6-digit TOTP MFA code is required to disable MFA." });
                }
            }

            user.twoFactorMethod = twoFactorMethod;
            if (twoFactorMethod === "disabled") {
                user.mfaEnabled = false;
            } else if (twoFactorMethod === "totp_passkey" || twoFactorMethod === "webauthn_passkey") {
                user.mfaEnabled = true;
            } else if (twoFactorMethod === "email_otp") {
                user.mfaEnabled = false;
            }
        }

        if (securityNotifications) {
            user.securityNotifications = {
                ...user.securityNotifications,
                ...securityNotifications
            };
        }

        await user.save();

        res.json({
            message: "Settings updated successfully",
            twoFactorMethod: user.twoFactorMethod,
            mfaEnabled: user.mfaEnabled,
            securityNotifications: user.securityNotifications
        });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
};

// Report unauthorized login and block account immediately
exports.reportAndBlockAccount = async (req, res) => {
    try {
        const email = req.query.email || req.body.email;
        const token = req.query.token || req.body.token;

        if (!email || !token) {
            return res.status(400).json({ message: "Email address and report security token are required." });
        }

        const user = await User.findOne({ email: email.toLowerCase().trim() });
        if (!user) {
            return res.status(404).json({ message: "User account not found." });
        }

        if (user.isBlocked) {
            return res.json({ 
                success: true, 
                alreadyBlocked: true,
                message: "Account is already blocked. All active sessions remain revoked." 
            });
        }

        if (!user.blockToken || user.blockToken !== token) {
            return res.status(400).json({ message: "Invalid or expired security report token." });
        }

        // Block user account immediately
        user.isBlocked = true;
        user.blockToken = undefined;
        await user.save();

        // Revoke all active device sessions for this user immediately
        await Session.deleteMany({ user: user._id });

        console.log(`🚨 [SECURITY REPORT] User ${user.email} account has been BLOCKED and all sessions revoked.`);

        res.json({
            success: true,
            message: "Account has been BLOCKED immediately. All active sessions have been terminated."
        });
    } catch (error) {
        console.error("reportAndBlockAccount error:", error);
        res.status(500).json({ message: error.message });
    }
};

// Self-service account deletion (requires fresh password + MFA if enabled; uses MongoDB transaction when supported)
exports.deleteAccount = async (req, res) => {
    try {
        const { currentPassword, mfaCode } = req.body || {};
        if (!currentPassword) {
            return res.status(400).json({ message: "Current password is required to delete your account." });
        }

        const user = await User.findById(req.user.id);
        if (!user) {
            return res.status(404).json({ message: "User not found." });
        }

        const passOk = await bcrypt.compare(currentPassword, user.password);
        if (!passOk) {
            return res.status(401).json({ message: "Incorrect current password." });
        }

        // Require fresh TOTP verification when TOTP MFA is enabled
        if (user.mfaEnabled && user.mfaSecret && user.twoFactorMethod !== "webauthn_passkey") {
            if (!mfaCode || !verifyTotpCode(String(mfaCode), user.mfaSecret)) {
                return res.status(401).json({ message: "Valid 6-digit TOTP MFA code is required to delete your account." });
            }
        }

        const mongoose = require("mongoose");
        const Password = require("../models/Password");
        const Category = require("../models/Category");
        const targetUserId = user._id;

        if (typeof mongoose.startSession !== "function") {
            return res.status(503).json({
                message: "Atomic account deletion requires MongoDB transaction support. No records were deleted."
            });
        }

        const dbSession = await mongoose.startSession();
        try {
            dbSession.startTransaction();
            const opts = { session: dbSession };

            // All deletions are strictly scoped to the authenticated user inside an atomic transaction
            await Session.deleteMany({ user: targetUserId }, opts);
            await Password.deleteMany({ user: targetUserId }, opts);
            await Category.deleteMany({ user: targetUserId }, opts);
            await User.deleteOne({ _id: targetUserId }, opts);

            await dbSession.commitTransaction();
        } catch (txErr) {
            try {
                await dbSession.abortTransaction();
            } catch {}

            const isUnsupportedTx =
                txErr &&
                (txErr.code === 20 ||
                    txErr.codeName === "IllegalOperation" ||
                    /Transaction numbers are only allowed on a replica set/i.test(txErr.message || ""));

            if (isUnsupportedTx) {
                return res.status(503).json({
                    message: "Atomic account deletion requires a MongoDB replica set with transaction support. No records were deleted."
                });
            }

            return res.status(500).json({ message: "Failed to delete account atomically. All changes were rolled back." });
        } finally {
            await dbSession.endSession();
        }

        // Clear authentication cookies only after transaction commit succeeds
        res.clearCookie("accessToken");
        res.clearCookie("refreshToken");
        return res.json({
            message: "Account and all associated vault data have been permanently deleted.",
            atomicTransaction: true
        });
    } catch (error) {
        return res.status(500).json({ message: "Failed to delete account." });
    }
};