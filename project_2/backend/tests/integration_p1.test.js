const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const bcrypt = require("bcrypt");
const mongoose = require("mongoose");
const otplib = require("otplib");
const jwt = require("jsonwebtoken");

const app = require("../app");
const authController = require("../controllers/authController");
const passwordController = require("../controllers/passwordController");
const User = require("../models/user");
const Password = require("../models/Password");
const Category = require("../models/Category");
const Session = require("../models/Session");

let server;
let baseUrl;

test.before(async () => {
    server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    baseUrl = `http://127.0.0.1:${port}`;
});

test.after(async () => {
    await new Promise((resolve) => server.close(resolve));
});

test("P1-1: Security headers (CSP, X-Frame-Options, Referrer-Policy, nosniff, Permissions-Policy) are present", async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.equal(res.headers.get("referrer-policy"), "no-referrer");
    assert.match(res.headers.get("permissions-policy") || "", /camera=\(\)/);

    const csp = res.headers.get("content-security-policy") || "";
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /object-src 'none'/);
    assert.match(csp, /https:\/\/api\.pwnedpasswords\.com/);
});

test("P1-2: CORS allows official origin and blocks untrusted origins", async () => {
    const allowedRes = await fetch(`${baseUrl}/`, {
        headers: { Origin: "https://kvaultx.onrender.com" }
    });
    assert.equal(allowedRes.headers.get("access-control-allow-origin"), "https://kvaultx.onrender.com");
    assert.equal(allowedRes.headers.get("access-control-allow-credentials"), "true");

    const blockedRes = await fetch(`${baseUrl}/`, {
        headers: { Origin: "https://evil-attacker.example" }
    });
    assert.equal(blockedRes.headers.get("access-control-allow-origin"), null);
});

test("P1-3: Cross-user vault isolation prevents User B from editing or deleting User A's items", async () => {
    const origFindOne = Password.findOne;
    const origDeleteOne = Password.deleteOne;

    let capturedFindFilter = null;
    let capturedDeleteFilter = null;

    Password.findOne = async (filter) => {
        capturedFindFilter = filter;
        // Simulate item owned by userA only
        return filter.user === "userA" ? { _id: filter._id, user: "userA" } : null;
    };
    Password.deleteOne = async (filter) => {
        capturedDeleteFilter = filter;
        return { deletedCount: filter.user === "userA" ? 1 : 0 };
    };

    const makeRes = () => ({
        statusCode: 200,
        body: null,
        status(c) { this.statusCode = c; return this; },
        json(b) { this.body = b; return this; }
    });

    try {
        const editRes = makeRes();
        await passwordController.editPassword(
            { params: { id: "item1" }, user: { id: "userB" }, body: { title: "Hijack" } },
            editRes
        );
        assert.equal(capturedFindFilter.user, "userB");
        assert.equal(editRes.statusCode, 404);

        const delRes = makeRes();
        await passwordController.deletePassword(
            { params: { id: "item1" }, user: { id: "userB" } },
            delRes
        );
        assert.equal(capturedDeleteFilter.user, "userB");
        assert.equal(delRes.statusCode, 404);
    } finally {
        Password.findOne = origFindOne;
        Password.deleteOne = origDeleteOne;
    }
});

test("P1-4: Self-service account deletion enforces password, MFA, transactions, rollback, and ordering", async () => {
    const origFindById = User.findById;
    const origPassDel = Password.deleteMany;
    const origCatDel = Category.deleteMany;
    const origSessDel = Session.deleteMany;
    const origUserDel = User.deleteOne;
    const origStartSession = mongoose.startSession;

    const hash = await bcrypt.hash("MyMaster!2026", 4);
    const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    const validTotp = String(await otplib.generate({ secret }));

    let deletedOrder = [];
    let txEvents = [];
    let shouldFailPasswordDelete = false;
    let mockMfaEnabled = false;

    mongoose.startSession = async () => ({
        startTransaction() { txEvents.push("start"); },
        async commitTransaction() { txEvents.push("commit"); },
        async abortTransaction() { txEvents.push("abort"); },
        async endSession() { txEvents.push("end"); }
    });

    User.findById = async () => ({
        _id: "user_123",
        password: hash,
        mfaEnabled: mockMfaEnabled,
        mfaSecret: secret,
        twoFactorMethod: mockMfaEnabled ? "totp_passkey" : "disabled"
    });
    Session.deleteMany = async (filter) => {
        assert.equal(filter.user, "user_123");
        deletedOrder.push("Session");
    };
    Password.deleteMany = async (filter) => {
        assert.equal(filter.user, "user_123");
        if (shouldFailPasswordDelete) throw new Error("Simulated DB failure");
        deletedOrder.push("Password");
    };
    Category.deleteMany = async (filter) => {
        assert.equal(filter.user, "user_123");
        deletedOrder.push("Category");
    };
    User.deleteOne = async (filter) => {
        assert.equal(filter._id, "user_123");
        deletedOrder.push("User");
    };

    const makeRes = () => ({
        statusCode: 200,
        body: null,
        cleared: [],
        status(c) { this.statusCode = c; return this; },
        json(b) { this.body = b; return this; },
        clearCookie(name) { this.cleared.push(name); }
    });

    try {
        // Missing & wrong password
        const r1 = makeRes();
        await authController.deleteAccount({ user: { id: "user_123" }, body: {} }, r1);
        assert.equal(r1.statusCode, 400);
        assert.equal(r1.cleared.length, 0);

        const r2 = makeRes();
        await authController.deleteAccount({ user: { id: "user_123" }, body: { currentPassword: "Wrong" } }, r2);
        assert.equal(r2.statusCode, 401);
        assert.equal(r2.cleared.length, 0);

        // MFA-enabled account deletion without TOTP or with invalid TOTP
        mockMfaEnabled = true;
        const r3 = makeRes();
        await authController.deleteAccount({ user: { id: "user_123" }, body: { currentPassword: "MyMaster!2026" } }, r3);
        assert.equal(r3.statusCode, 401);
        assert.equal(r3.cleared.length, 0);

        const r4 = makeRes();
        await authController.deleteAccount({ user: { id: "user_123" }, body: { currentPassword: "MyMaster!2026", mfaCode: "000001" } }, r4);
        assert.equal(r4.statusCode, 401);
        assert.equal(r4.cleared.length, 0);

        // Transaction failure -> rollback, no cookies cleared, User not deleted
        deletedOrder = [];
        txEvents = [];
        shouldFailPasswordDelete = true;
        const rFail = makeRes();
        await authController.deleteAccount({ user: { id: "user_123" }, body: { currentPassword: "MyMaster!2026", mfaCode: validTotp } }, rFail);
        assert.equal(rFail.statusCode, 500);
        assert.deepEqual(txEvents, ["start", "abort", "end"]);
        assert.ok(!deletedOrder.includes("User"));
        assert.equal(rFail.cleared.length, 0);

        // Successful deletion with valid password + valid TOTP + transaction commit
        deletedOrder = [];
        txEvents = [];
        shouldFailPasswordDelete = false;
        const rOk = makeRes();
        await authController.deleteAccount({ user: { id: "user_123" }, body: { currentPassword: "MyMaster!2026", mfaCode: validTotp } }, rOk);
        assert.equal(rOk.statusCode, 200);
        assert.equal(rOk.body.atomicTransaction, true);
        assert.deepEqual(txEvents, ["start", "commit", "end"]);
        assert.deepEqual(deletedOrder, ["Session", "Password", "Category", "User"]);
        assert.deepEqual(rOk.cleared.sort(), ["accessToken", "refreshToken"]);
    } finally {
        User.findById = origFindById;
        Password.deleteMany = origPassDel;
        Category.deleteMany = origCatDel;
        Session.deleteMany = origSessDel;
        User.deleteOne = origUserDel;
        mongoose.startSession = origStartSession;
    }
});

test("P1-5: Privacy, terms, login, signup, and dashboard pages do not make false zero-knowledge claims", () => {
    const files = [
        "../../frontend/pages/privacy.html",
        "../../frontend/pages/terms.html",
        "../../frontend/pages/login.html",
        "../../frontend/pages/signup.html",
        "../../frontend/pages/dashboard.html"
    ];
    for (const rel of files) {
        const content = fs.readFileSync(path.join(__dirname, rel), "utf8");
        assert.doesNotMatch(
            content,
            /Zero-Knowledge Certified|Zero-Knowledge Terms|Zero-Knowledge Encryption|Zero-Knowledge Password Vault|zero-knowledge standards|AES-256-GCM/i,
            `Found inaccurate claim in ${rel}`
        );
    }

    const readme = fs.readFileSync(path.join(__dirname, "../../README.md"), "utf8");
    assert.doesNotMatch(readme, /zero-knowledge web-based password manager/i);

    const authSrc = fs.readFileSync(path.join(__dirname, "../controllers/authController.js"), "utf8");
    assert.doesNotMatch(authSrc, /zero-knowledge AES-256 encryption/i);
});

test("P1-6: deleteAccount fails safely when transactions are unavailable and refreshToken is rejected after deletion", async () => {
    const origFindById = User.findById;
    const origPassDel = Password.deleteMany;
    const origCatDel = Category.deleteMany;
    const origSessDel = Session.deleteMany;
    const origSessFind = Session.findById;
    const origUserDel = User.deleteOne;
    const origStartSession = mongoose.startSession;
    const origRefreshSecret = process.env.JWT_REFRESH_SECRET;
    process.env.JWT_REFRESH_SECRET = "test_refresh_secret_at_least_16_chars";

    const hash = await bcrypt.hash("MyMaster!2026", 4);
    let anyDeleted = false;

    User.findById = async () => ({ _id: "user_123", password: hash, mfaEnabled: false });
    Session.deleteMany = async () => { anyDeleted = true; };
    Password.deleteMany = async () => { anyDeleted = true; };
    Category.deleteMany = async () => { anyDeleted = true; };
    User.deleteOne = async () => { anyDeleted = true; };

    const makeRes = () => ({
        statusCode: 200,
        body: null,
        cleared: [],
        status(c) { this.statusCode = c; return this; },
        json(b) { this.body = b; return this; },
        clearCookie(name) { this.cleared.push(name); }
    });

    try {
        // 1. mongoose.startSession unavailable -> 503, 0 deletions, cookies retained
        mongoose.startSession = undefined;
        const rUnavail = makeRes();
        await authController.deleteAccount({ user: { id: "user_123" }, body: { currentPassword: "MyMaster!2026" } }, rUnavail);
        assert.equal(rUnavail.statusCode, 503);
        assert.equal(anyDeleted, false);
        assert.equal(rUnavail.cleared.length, 0);

        // 2. Standalone MongoDB IllegalOperation on startTransaction -> 503, 0 deletions, cookies retained
        let aborted = false;
        mongoose.startSession = async () => ({
            startTransaction() {
                const err = new Error("Transaction numbers are only allowed on a replica set member or mongos");
                err.code = 20;
                err.codeName = "IllegalOperation";
                throw err;
            },
            async commitTransaction() {},
            async abortTransaction() { aborted = true; },
            async endSession() {}
        });
        const rStandalone = makeRes();
        await authController.deleteAccount({ user: { id: "user_123" }, body: { currentPassword: "MyMaster!2026" } }, rStandalone);
        assert.equal(rStandalone.statusCode, 503);
        assert.equal(aborted, true);
        assert.equal(anyDeleted, false);
        assert.equal(rStandalone.cleared.length, 0);

        // 3. Refresh token rejected after account/session deletion
        Session.findById = async () => null;
        const refTok = jwt.sign({ id: "user_123", sessionId: "deleted_sess" }, process.env.JWT_REFRESH_SECRET, { expiresIn: "7d" });
        const refRes = makeRes();
        await authController.refreshToken({ cookies: {}, body: { refreshToken: refTok } }, refRes);
        assert.equal(refRes.statusCode, 401);
    } finally {
        User.findById = origFindById;
        Password.deleteMany = origPassDel;
        Category.deleteMany = origCatDel;
        Session.deleteMany = origSessDel;
        Session.findById = origSessFind;
        User.deleteOne = origUserDel;
        mongoose.startSession = origStartSession;
        if (origRefreshSecret === undefined) delete process.env.JWT_REFRESH_SECRET;
        else process.env.JWT_REFRESH_SECRET = origRefreshSecret;
    }
});
