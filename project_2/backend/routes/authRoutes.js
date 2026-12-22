const express = require("express");
const router = express.Router();
const authMiddleware = require("../middleware/authMiddleware");
const { createRateLimiter } = require("../middleware/rateLimitMiddleware");

const loginLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 15,
    keyGenerator: (req, ip) => `login:${ip}:${(req.body?.email || "").toString().toLowerCase()}`,
    message: "Too many login attempts. Please try again in 15 minutes."
});

const signupLimiter = createRateLimiter({
    windowMs: 60 * 60 * 1000,
    max: 10,
    keyGenerator: (req, ip) => `signup:${ip}`,
    message: "Too many registration attempts from this IP. Please try again later."
});

const otpLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 10,
    keyGenerator: (req, ip) => `otp:${ip}:${(req.body?.email || "").toString().toLowerCase()}`,
    message: "Too many OTP/MFA attempts. Please wait 15 minutes."
});

const {
    signup,
    getCaptcha,
    login,
    refreshToken,
    logout,
    forgotPassword,
    resetPassword,
    setupMFA,
    getLoginQr,
    verifyMFA,
    disableMFA,
    webauthnRegisterChallenge,
    webauthnRegisterVerify,
    webauthnLoginChallenge,
    webauthnLoginVerify,
    passkeySessionLogin,
    getSessions,
    revokeSession,
    getProfile,
    getSettings,
    updateSettings,
    reportAndBlockAccount,
    changePassword,
    deleteAccount
} = require("../controllers/authController");

// Public auth routes
router.post(["/signup", "/register"], signupLimiter, signup);
router.get("/captcha", getCaptcha);
router.post("/login", loginLimiter, login);
router.post("/refresh-token", refreshToken);
router.post("/logout", logout);
router.post("/forgot-password", otpLimiter, forgotPassword);
router.post("/reset-password", otpLimiter, resetPassword);
router.post("/mfa/login-qr", getLoginQr);
router.get("/report-block", reportAndBlockAccount);
router.post("/report-block", reportAndBlockAccount);

// WebAuthn Public login routes
router.post("/webauthn/login-challenge", loginLimiter, webauthnLoginChallenge);
router.post("/webauthn/login-verify", loginLimiter, webauthnLoginVerify);
router.post("/passkey-session", passkeySessionLogin);

// Protected auth routes
router.post("/change-password", authMiddleware, changePassword);
router.post("/mfa/setup", authMiddleware, setupMFA);
router.post("/mfa/verify", authMiddleware, otpLimiter, verifyMFA);
router.post("/mfa/disable", authMiddleware, otpLimiter, disableMFA);

router.post("/webauthn/register-challenge", authMiddleware, webauthnRegisterChallenge);
router.post("/webauthn/register/challenge", authMiddleware, webauthnRegisterChallenge);
router.post("/webauthn/register-verify", authMiddleware, webauthnRegisterVerify);
router.post("/webauthn/register/verify", authMiddleware, webauthnRegisterVerify);

router.get("/sessions", authMiddleware, getSessions);
router.delete("/sessions/:id", authMiddleware, revokeSession);
router.get("/profile", authMiddleware, getProfile);
router.get("/settings", authMiddleware, getSettings);
router.post("/settings", authMiddleware, updateSettings);
router.delete("/account", authMiddleware, deleteAccount);

module.exports = router;