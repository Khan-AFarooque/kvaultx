const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");

const { validateRequiredSecrets } = require("../config/validateSecrets");
const { createRateLimiter } = require("../middleware/rateLimitMiddleware");
const authController = require("../controllers/authController");
const authMiddleware = require("../middleware/authMiddleware");
const encryption = require("../utils/encryption");
const User = require("../models/user");
const Session = require("../models/Session");
const xssSani = require("../../frontend/js/xss-sanitizer");

function makeMockRes() {
    const headers = {};
    const out = {
        statusCode: 200,
        body: null,
        headers,
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(payload) {
            this.body = payload;
            return this;
        },
        setHeader(k, v) {
            headers[k.toLowerCase()] = v;
        }
    };
    return out;
}

test("1 & 2. passkeySessionLogin is disabled and email alone never authenticates", async () => {
    const res1 = makeMockRes();
    await authController.passkeySessionLogin({ body: {} }, res1);
    assert.equal(res1.statusCode, 410);
    assert.equal(res1.body.accessToken, undefined);

    const res2 = makeMockRes();
    await authController.passkeySessionLogin({ body: { email: "victim@example.com" } }, res2);
    assert.equal(res2.statusCode, 410);
    assert.equal(res2.body.accessToken, undefined);
});

test("3 & 4. Unauthenticated TOTP QR endpoint fails and never exposes mfaSecret or otpAuthUrl", async () => {
    const res = makeMockRes();
    await authController.getLoginQr({ body: { email: "victim@example.com" } }, res);
    assert.equal(res.statusCode, 401);
    assert.equal(res.body.qrCode, undefined);
    assert.equal(res.body.otpAuthUrl, undefined);
    assert.equal(res.body.secret, undefined);
});

test("5. Missing mandatory secrets fail fast without printing secret values", () => {
    assert.throws(
        () => validateRequiredSecrets({ JWT_SECRET: "short", JWT_REFRESH_SECRET: "", ENCRYPTION_KEY: "" }),
        /FATAL: Missing or too-short mandatory security environment variable/
    );

    const prevKey = process.env.ENCRYPTION_KEY;
    delete process.env.ENCRYPTION_KEY;
    assert.throws(() => encryption.encrypt("secret"), /ENCRYPTION_KEY environment variable is missing/);
    if (prevKey !== undefined) process.env.ENCRYPTION_KEY = prevKey;
});

test("6. MFA cannot be disabled via updateSettings without fresh password and TOTP verification", async () => {
    const origFindById = User.findById;
    const hash = await bcrypt.hash("CorrectMaster!123", 4);
    let saved = false;

    User.findById = async () => ({
        _id: "u1",
        password: hash,
        mfaEnabled: true,
        mfaSecret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        twoFactorMethod: "totp_passkey",
        securityNotifications: { loginAlerts: true, leakAlerts: true },
        async save() { saved = true; }
    });

    try {
        // Missing password
        const r1 = makeMockRes();
        await authController.updateSettings({ user: { id: "u1" }, body: { twoFactorMethod: "disabled" } }, r1);
        assert.equal(r1.statusCode, 400);
        assert.equal(saved, false);

        // Wrong password
        const r2 = makeMockRes();
        await authController.updateSettings({ user: { id: "u1" }, body: { twoFactorMethod: "disabled", currentPassword: "WrongPassword" } }, r2);
        assert.equal(r2.statusCode, 401);
        assert.equal(saved, false);

        // Correct password but missing TOTP code
        const r3 = makeMockRes();
        await authController.updateSettings({ user: { id: "u1" }, body: { twoFactorMethod: "disabled", currentPassword: "CorrectMaster!123" } }, r3);
        assert.equal(r3.statusCode, 401);
        assert.equal(saved, false);
    } finally {
        User.findById = origFindById;
    }
});

test("7. Rate limiter throttles excessive login/OTP attempts with 429 and Retry-After", () => {
    const limiter = createRateLimiter({ windowMs: 60000, max: 3, keyGenerator: (req, ip) => `${ip}:${req.body?.email || ""}` });
    const req = { ip: "10.0.0.1", body: { email: "test@example.com" } };

    for (let i = 0; i < 3; i++) {
        let called = false;
        limiter(req, makeMockRes(), () => { called = true; });
        assert.equal(called, true);
    }

    const blockedRes = makeMockRes();
    let blockedNext = false;
    limiter(req, blockedRes, () => { blockedNext = true; });
    assert.equal(blockedNext, false);
    assert.equal(blockedRes.statusCode, 429);
    assert.ok(Number(blockedRes.headers["retry-after"]) >= 1);
});

test("8. Sensitive secrets (mfaSecret, OTP) are never logged in authController.js", () => {
    const src = fs.readFileSync(path.join(__dirname, "../controllers/authController.js"), "utf8");
    assert.doesNotMatch(src, /console\.log\([^)]*mfaSecret/);
    assert.doesNotMatch(src, /console\.log\([^)]*\$\{otp\}/);
});

test("9. Revoked sessions cannot access protected endpoints", async () => {
    const origJwtSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "test_jwt_secret_at_least_16_chars_long";

    const origSessionFind = Session.findById;
    const origUserFind = User.findById;

    Session.findById = () => ({
        select: async () => ({ isValid: false, user: "507f1f77bcf86cd799439011" })
    });
    User.findById = () => ({
        select: async () => ({ _id: "507f1f77bcf86cd799439011", isBlocked: false })
    });

    try {
        const token = jwt.sign(
            { id: "507f1f77bcf86cd799439011", sessionId: "507f1f77bcf86cd799439022" },
            process.env.JWT_SECRET,
            { expiresIn: "15m" }
        );
        const res = makeMockRes();
        let nextCalled = false;
        await authMiddleware(
            { headers: { authorization: `Bearer ${token}` }, cookies: {} },
            res,
            () => { nextCalled = true; }
        );
        assert.equal(nextCalled, false);
        assert.equal(res.statusCode, 401);
        assert.equal(res.body.code, "SESSION_REVOKED");
    } finally {
        Session.findById = origSessionFind;
        User.findById = origUserFind;
        if (origJwtSecret === undefined) delete process.env.JWT_SECRET;
        else process.env.JWT_SECRET = origJwtSecret;
    }
});

test("10. Stored XSS payloads are neutralized by sanitizeSafeUrl and safe DOM rendering", () => {
    assert.equal(xssSani.sanitizeSafeUrl("javascript:alert(1)"), "");
    assert.equal(xssSani.sanitizeSafeUrl("data:text/html,<script>alert(1)</script>"), "");
    assert.equal(xssSani.sanitizeSafeUrl("https://example.com/login"), "https://example.com/login");

    // Minimal DOM mock to verify renderSafeVaultItems never uses innerHTML for user strings
    const createdNodes = [];
    const makeEl = (tag) => {
        const el = {
            tagName: tag.toUpperCase(),
            children: [],
            style: {},
            dataset: {},
            _text: "",
            _html: "",
            set textContent(v) { this._text = String(v); },
            get textContent() { return this._text; },
            set innerHTML(v) {
                if (v !== "") throw new Error("Unexpected non-empty innerHTML assignment!");
                this._html = v;
                this.children = [];
            },
            get innerHTML() { return this._html; },
            appendChild(child) { this.children.push(child); return child; },
            addEventListener() {}
        };
        createdNodes.push(el);
        return el;
    };

    const prevDoc = globalThis.document;
    globalThis.document = {
        createElement: makeEl,
        createTextNode: (t) => ({ nodeType: 3, textContent: String(t) })
    };

    try {
        const container = makeEl("div");
        xssSani.renderSafeVaultItems(
            container,
            [{
                id: "1",
                title: "<img src=x onerror=alert(1)>",
                username: "user';alert(1);//",
                password: "';alert(1);//",
                url: "javascript:alert(1)",
                notes: "<script>alert(1)</script>",
                category: "Work"
            }],
            false,
            {
                getCategoryColor: () => "#10b981",
                calcPasswordStrength: () => ({ isWeak: true }),
                onCopy: () => {},
                onToggleFavorite: () => {},
                onEdit: () => {},
                onDelete: () => {},
                onFixAi: () => {},
                onToggleReveal: () => {}
            }
        );

        const anchors = createdNodes.filter((n) => n.tagName === "A");
        assert.equal(anchors.length, 0); // javascript: URL was completely dropped
    } finally {
        globalThis.document = prevDoc;
    }
});

test("11. Frontend auth.js uses /webauthn/login-challenge & /webauthn/login-verify (never /passkey-session)", () => {
    const authSrc = fs.readFileSync(path.join(__dirname, "../../frontend/js/auth.js"), "utf8");
    assert.doesNotMatch(authSrc, /passkey-session/);
    assert.match(authSrc, /\/webauthn\/login-challenge/);
    assert.match(authSrc, /\/webauthn\/login-verify/);
});

test("12. webauthnRegisterVerify rejects missing, expired, cross-user, and replayed challenges", async () => {
    const origJwtSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "test_jwt_secret_at_least_16_chars_long";

    try {
        // Missing challengeToken
        const r1 = makeMockRes();
        await authController.webauthnRegisterVerify({ user: { id: "u1" }, body: {} }, r1);
        assert.equal(r1.statusCode, 400);

        // Expired challengeToken
        const expiredToken = jwt.sign({ challenge: "ch_exp", userId: "u1" }, process.env.JWT_SECRET, { expiresIn: -10 });
        const r2 = makeMockRes();
        await authController.webauthnRegisterVerify({ user: { id: "u1" }, body: { attestationResponse: {}, challengeToken: expiredToken } }, r2);
        assert.equal(r2.statusCode, 400);

        // Cross-user challengeToken
        const crossUserToken = jwt.sign({ challenge: "ch_cross", userId: "u2" }, process.env.JWT_SECRET, { expiresIn: "5m" });
        const r3 = makeMockRes();
        await authController.webauthnRegisterVerify({ user: { id: "u1" }, body: { attestationResponse: {}, challengeToken: crossUserToken } }, r3);
        assert.equal(r3.statusCode, 403);

        // Reused/replayed challengeToken (first call consumes challenge, second call rejects replay)
        const validToken = jwt.sign({ challenge: "ch_replay_unique_1", userId: "u1" }, process.env.JWT_SECRET, { expiresIn: "5m" });
        const r4a = makeMockRes();
        await authController.webauthnRegisterVerify({ user: { id: "u1" }, body: { attestationResponse: { response: {} }, challengeToken: validToken } }, r4a);
        const r4b = makeMockRes();
        await authController.webauthnRegisterVerify({ user: { id: "u1" }, body: { attestationResponse: { response: {} }, challengeToken: validToken } }, r4b);
        assert.equal(r4b.statusCode, 400);
        assert.match(r4b.body.message, /already used/i);
    } finally {
        if (origJwtSecret === undefined) delete process.env.JWT_SECRET;
        else process.env.JWT_SECRET = origJwtSecret;
    }
});

test("13. disableMFA requires currentPassword and valid TOTP code, and succeeds when both are valid", async () => {
    const origFindById = User.findById;
    const hash = await bcrypt.hash("CorrectMaster!123", 4);
    const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    const otplib = require("otplib");
    let validCode = "000000";
    if (typeof otplib.generate === "function") {
        validCode = String(await otplib.generate({ secret }));
    } else if (typeof otplib.generateSync === "function") {
        validCode = String(otplib.generateSync({ secret }));
    }

    const mockUser = {
        _id: "u1",
        password: hash,
        mfaEnabled: true,
        mfaSecret: secret,
        twoFactorMethod: "totp_passkey",
        async save() {}
    };
    User.findById = async () => mockUser;

    try {
        // Missing password
        const r1 = makeMockRes();
        await authController.disableMFA({ user: { id: "u1" }, body: { code: validCode } }, r1);
        assert.equal(r1.statusCode, 400);

        // Wrong password
        const r2 = makeMockRes();
        await authController.disableMFA({ user: { id: "u1" }, body: { currentPassword: "Wrong", code: validCode } }, r2);
        assert.equal(r2.statusCode, 401);

        // Invalid TOTP
        const r3 = makeMockRes();
        await authController.disableMFA({ user: { id: "u1" }, body: { currentPassword: "CorrectMaster!123", code: "000001" } }, r3);
        assert.equal(r3.statusCode, 400);

        // Valid password + valid TOTP
        if (validCode !== "000000") {
            const r4 = makeMockRes();
            await authController.disableMFA({ user: { id: "u1" }, body: { currentPassword: "CorrectMaster!123", code: validCode } }, r4);
            assert.equal(r4.statusCode, 200);
            assert.equal(mockUser.mfaEnabled, false);
            assert.equal(mockUser.twoFactorMethod, "disabled");
        }
    } finally {
        User.findById = origFindById;
    }
});

test("14. authMiddleware handles valid, expired, and mismatched-ownership sessions", async () => {
    const origJwtSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "test_jwt_secret_at_least_16_chars_long";

    const origSessionFind = Session.findById;
    const origUserFind = User.findById;

    try {
        // Valid session
        Session.findById = () => ({ select: async () => ({ isValid: true, user: "u1" }) });
        User.findById = () => ({ select: async () => ({ _id: "u1", isBlocked: false }) });
        const validTok = jwt.sign({ id: "u1", sessionId: "s1" }, process.env.JWT_SECRET, { expiresIn: "15m" });
        let validNext = false;
        await authMiddleware({ headers: { authorization: `Bearer ${validTok}` }, cookies: {} }, makeMockRes(), () => { validNext = true; });
        assert.equal(validNext, true);

        // Expired token
        const expTok = jwt.sign({ id: "u1", sessionId: "s1" }, process.env.JWT_SECRET, { expiresIn: -10 });
        const expRes = makeMockRes();
        await authMiddleware({ headers: { authorization: `Bearer ${expTok}` }, cookies: {} }, expRes, () => {});
        assert.equal(expRes.statusCode, 401);
        assert.equal(expRes.body.code, "TOKEN_EXPIRED");

        // Mismatched session ownership
        Session.findById = () => ({ select: async () => ({ isValid: true, user: "u2" }) });
        const mismatchRes = makeMockRes();
        await authMiddleware({ headers: { authorization: `Bearer ${validTok}` }, cookies: {} }, mismatchRes, () => {});
        assert.equal(mismatchRes.statusCode, 401);
        assert.equal(mismatchRes.body.code, "SESSION_REVOKED");
    } finally {
        Session.findById = origSessionFind;
        User.findById = origUserFind;
        if (origJwtSecret === undefined) delete process.env.JWT_SECRET;
        else process.env.JWT_SECRET = origJwtSecret;
    }
});

test("15. dashboard.js removes unescaped userMenuBtn innerHTML, raw item.url href, and inline copyVaultPassword", () => {
    const dashSrc = fs.readFileSync(path.join(__dirname, "../../frontend/js/dashboard.js"), "utf8");
    assert.doesNotMatch(dashSrc, /userMenuBtn\.innerHTML\s*=\s*`<span>👤<\/span>\s*\$\{name\}/);
    assert.doesNotMatch(dashSrc, /<a href="\$\{item\.url\}"/);
    assert.doesNotMatch(dashSrc, /onclick="copyVaultPassword\(/);
});
