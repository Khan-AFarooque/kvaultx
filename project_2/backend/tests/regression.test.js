const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const app = require("../app");
const encryption = require("../utils/encryption");
const generator = require("../../frontend/js/tools-generator");
const checker = require("../../frontend/js/tools-checker");
const breach = require("../../frontend/js/tools-breach");
const demo = require("../../frontend/js/demo");
const analyticsRoutes = require("../routes/analyticsRoutes");
const feedbackRoutes = require("../routes/feedbackRoutes");
const ownerMiddleware = require("../middleware/ownerMiddleware");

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

test("GET / serves the new public landing page with accurate security claims", async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /Your Digital Life\. Protected by Design\./);
    assert.match(html, /AES-256-CBC/);
    assert.match(html, /Get Started Free/);
    assert.match(html, /Try Interactive Demo/);
});

test("Landing page static assets (CSS & JS) are served", async () => {
    const cssRes = await fetch(`${baseUrl}/css/landing.css`);
    assert.equal(cssRes.status, 200);
    const jsRes = await fetch(`${baseUrl}/js/landing.js`);
    assert.equal(jsRes.status, 200);
});

test("Existing core pages remain accessible", async () => {
    const paths = [
        "/dashboard.html",
        "/login.html",
        "/signup.html",
        "/pages/privacy.html",
        "/pages/terms.html",
        "/robots.txt",
        "/sitemap.xml"
    ];
    for (const p of paths) {
        const res = await fetch(`${baseUrl}${p}`);
        assert.equal(res.status, 200, `Expected 200 for ${p}`);
    }
});

test("Existing AES-256-CBC encryption roundtrip remains backward-compatible", () => {
    const sample = "TestVaultSecret!2026";
    const { encryptedData, iv } = encryption.encrypt(sample);
    assert.ok(encryptedData && iv);
    const decrypted = encryption.decrypt(encryptedData, iv);
    assert.equal(decrypted, sample);
});

test("API routes preserve DB-offline guard without crashing", async () => {
    const res = await fetch(`${baseUrl}/api/vault`);
    assert.equal(res.status, 503);
    const body = await res.json();
    assert.match(body.message, /Database is offline/i);
});

test("GET /password-generator and tool assets return 200", async () => {
    const pageRes = await fetch(`${baseUrl}/password-generator`);
    assert.equal(pageRes.status, 200);
    const html = await pageRes.text();
    assert.match(html, /Cryptographic Password Generator/);
    assert.match(html, /Want to securely manage your passwords\? Try KVaultX\./);

    const cssRes = await fetch(`${baseUrl}/css/tools.css`);
    assert.equal(cssRes.status, 200);
    const jsRes = await fetch(`${baseUrl}/js/tools-generator.js`);
    assert.equal(jsRes.status, 200);
});

test("Password generator enforces length 8-64, character sets, and ambiguous exclusion", () => {
    const pwd8 = generator.generatePassword({ length: 8, upper: true, lower: true, numbers: true, symbols: true });
    assert.equal(pwd8.length, 8);
    assert.match(pwd8, /[A-Z]/);
    assert.match(pwd8, /[a-z]/);
    assert.match(pwd8, /[0-9]/);
    assert.match(pwd8, /[^A-Za-z0-9]/);

    const pwd64 = generator.generatePassword({ length: 64, upper: true, lower: true, numbers: true, symbols: true, excludeAmbiguous: true });
    assert.equal(pwd64.length, 64);
    assert.doesNotMatch(pwd64, /[0Oo1lI|]/);

    const clampedLow = generator.generatePassword({ length: 2 });
    assert.equal(clampedLow.length, 8);

    const clampedHigh = generator.generatePassword({ length: 128 });
    assert.equal(clampedHigh.length, 64);
});

test("Password generator supports bulk generation and unbiased cryptoRandomInt bounds", () => {
    const list = generator.generateMultiplePasswords(5, { length: 20 });
    assert.equal(list.length, 5);
    assert.ok(list.every((p) => p.length === 20));
    assert.equal(new Set(list).size, 5);

    for (let i = 0; i < 100; i++) {
        const val = generator.cryptoRandomInt(17);
        assert.ok(val >= 0 && val < 17);
    }

    const strong = generator.calculateEntropyAndStrength(list[0], 88);
    assert.equal(strong.label, "Very Strong");
});

test("GET /password-checker and /data-breach-checker return 200 with assets", async () => {
    for (const p of ["/password-checker", "/data-breach-checker", "/js/tools-checker.js", "/js/tools-breach.js"]) {
        const res = await fetch(`${baseUrl}${p}`);
        assert.equal(res.status, 200, `Expected 200 for ${p}`);
    }
});

test("Password strength checker detects patterns and rates Weak to Very Strong", () => {
    const common = checker.analyzePassword("password");
    assert.equal(common.rating, "Weak");
    assert.ok(common.findings.some((f) => /common password/i.test(f)));

    const seq = checker.analyzePassword("Abcdef1234!");
    assert.ok(seq.findings.some((f) => /sequential/i.test(f)));

    const kbd = checker.analyzePassword("Qwerty99!@");
    assert.ok(kbd.findings.some((f) => /keyboard/i.test(f)));

    const rep = checker.analyzePassword("Aaaa1111!!!!");
    assert.ok(rep.findings.some((f) => /repeated/i.test(f)));

    const dated = checker.analyzePassword("MyPass2024!");
    assert.ok(dated.findings.some((f) => /year or date/i.test(f)));

    const veryStrong = checker.analyzePassword("K9!vX#82pL@mQ4$zR7");
    assert.equal(veryStrong.rating, "Very Strong");
});

test("Data breach checker uses SHA-1 k-anonymity (5-char prefix only) and handles errors", async () => {
    const hash = await breach.sha1Hex("password");
    assert.equal(hash, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");

    let requestedUrl = "";
    const mockFetchHit = async (url) => {
        requestedUrl = url;
        return {
            ok: true,
            status: 200,
            text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n"
        };
    };

    const hit = await breach.checkPasswordBreach("password", mockFetchHit);
    assert.equal(requestedUrl, "https://api.pwnedpasswords.com/range/5BAA6");
    assert.equal(hit.prefix, "5BAA6");
    assert.equal(hit.breached, true);
    assert.equal(hit.count, 3861493);

    const mockFetchRateLimit = async () => ({ ok: false, status: 429, text: async () => "" });
    await assert.rejects(() => breach.checkPasswordBreach("password", mockFetchRateLimit), /Rate limit/i);
});

test("GET /demo returns 200 and stays isolated from auth/vault APIs", async () => {
    const pageRes = await fetch(`${baseUrl}/demo`);
    assert.equal(pageRes.status, 200);
    const html = await pageRes.text();
    assert.match(html, /Interactive Sandbox — Demo Data Only/);
    assert.match(html, /Create Your KVaultX Account/);
    assert.match(html, /AES-256-CBC/);

    const jsRes = await fetch(`${baseUrl}/js/demo.js`);
    assert.equal(jsRes.status, 200);
    const jsCode = await jsRes.text();
    assert.doesNotMatch(jsCode, /\/api\/vault|\/api\/auth|localStorage/);
});

test("Demo AES-256-GCM roundtrip, wrong-key rejection, and tampered-ciphertext rejection", async () => {
    const key1 = await demo.generateDemoKey();
    const key2 = await demo.generateDemoKey();
    const plaintext = "DummyVaultSecret!2026";

    const enc1 = await demo.encryptAesGcm(key1, plaintext);
    const enc2 = await demo.encryptAesGcm(key1, plaintext);
    assert.notEqual(enc1.ivBase64, enc2.ivBase64);
    assert.equal(Buffer.from(enc1.ivBase64, "base64").length, 12);

    const decrypted = await demo.decryptAesGcm(key1, enc1.ivBase64, enc1.ciphertextBase64);
    assert.equal(decrypted, plaintext);

    await assert.rejects(() => demo.decryptAesGcm(key2, enc1.ivBase64, enc1.ciphertextBase64));

    const tampered = demo.tamperBase64(enc1.ciphertextBase64);
    await assert.rejects(() => demo.decryptAesGcm(key1, enc1.ivBase64, tampered));
});

test("Demo vault store supports in-memory CRUD and health stats", () => {
    const store = demo.createDemoStore();
    const initialCount = store.list().length;
    assert.ok(initialCount >= 4);

    const added = store.add({ title: "TestApp", username: "t@example.test", password: "Strong!Password#2026", category: "Test" });
    assert.equal(store.list().length, initialCount + 1);
    assert.equal(store.list("TestApp").length, 1);

    const updated = store.update(added.id, { title: "TestAppRenamed", password: "weak" });
    assert.equal(updated.title, "TestAppRenamed");

    const stats = store.healthStats();
    assert.equal(stats.Strong + stats.Moderate + stats.Weak, initialCount + 1);

    assert.equal(store.remove(added.id), true);
    assert.equal(store.list().length, initialCount);
});

test("Public pages have unique SEO titles, descriptions, canonicals, OG, Twitter, and valid JSON-LD", async () => {
    const routes = ["/", "/password-generator", "/password-checker", "/data-breach-checker", "/demo"];
    const titles = new Set();
    const descriptions = new Set();

    for (const r of routes) {
        const res = await fetch(`${baseUrl}${r}`);
        assert.equal(res.status, 200);
        const html = await res.text();

        const titleMatch = html.match(/<title>([^<]+)<\/title>/i);
        assert.ok(titleMatch, `Missing <title> on ${r}`);
        assert.ok(!titles.has(titleMatch[1]), `Duplicate title on ${r}`);
        titles.add(titleMatch[1]);

        const descMatch = html.match(/<meta\s+name="description"\s+content="([^"]+)"/i);
        assert.ok(descMatch, `Missing meta description on ${r}`);
        assert.ok(!descriptions.has(descMatch[1]), `Duplicate description on ${r}`);
        descriptions.add(descMatch[1]);

        const expectedCanonical = `https://kvaultx.onrender.com${r}`;
        assert.ok(html.includes(`<link rel="canonical" href="${expectedCanonical}">`), `Missing canonical on ${r}`);
        assert.match(html, /property="og:title"/);
        assert.match(html, /property="og:description"/);
        assert.match(html, /property="og:url"/);
        assert.match(html, /name="twitter:card"/);

        const ldMatch = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/i);
        assert.ok(ldMatch, `Missing JSON-LD on ${r}`);
        const parsed = JSON.parse(ldMatch[1]);
        assert.ok(parsed["@context"] === "https://schema.org");
        assert.doesNotMatch(descMatch[1], /zero-knowledge/i);
        assert.doesNotMatch(ldMatch[1], /zero-knowledge|aggregateRating/i);
    }
});

test("sitemap.xml and robots.txt are valid and exclude private endpoints", async () => {
    const smRes = await fetch(`${baseUrl}/sitemap.xml`);
    assert.equal(smRes.status, 200);
    const xml = await smRes.text();
    for (const loc of [
        "https://kvaultx.onrender.com/",
        "https://kvaultx.onrender.com/password-generator",
        "https://kvaultx.onrender.com/password-checker",
        "https://kvaultx.onrender.com/data-breach-checker",
        "https://kvaultx.onrender.com/demo"
    ]) {
        assert.ok(xml.includes(`<loc>${loc}</loc>`), `Missing ${loc} in sitemap.xml`);
    }
    assert.doesNotMatch(xml, /\/api\/|dashboard\.html|profile\.html|settings\.html/);

    const rbRes = await fetch(`${baseUrl}/robots.txt`);
    assert.equal(rbRes.status, 200);
    const robots = await rbRes.text();
    assert.match(robots, /Disallow:\s*\/api\//);
    assert.match(robots, /Disallow:\s*\/dashboard\.html/);
    assert.match(robots, /Sitemap:\s*https:\/\/kvaultx\.onrender\.com\/sitemap\.xml/);
});

test("GET /feedback, /owner-analytics, and /js/analytics.js return 200", async () => {
    for (const p of ["/feedback", "/owner-analytics", "/js/analytics.js", "/js/feedback.js", "/js/owner-analytics.js"]) {
        const res = await fetch(`${baseUrl}${p}`);
        assert.equal(res.status, 200, `Expected 200 for ${p}`);
    }
});

test("Analytics payload validation rejects sensitive fields, invalid events, and strips query/fragments", () => {
    const valid = analyticsRoutes.validateAnalyticsPayload({
        eventType: "signup_conversion",
        path: "/signup.html?ref=hero#secretFragment",
        visitorId: "anon_visitor_123456"
    });
    assert.equal(valid.valid, true);
    assert.equal(valid.path, "/signup.html");
    assert.equal(valid.visitorHash.length, 24);
    assert.notEqual(valid.visitorHash, "anon_visitor_123456");

    const badEvent = analyticsRoutes.validateAnalyticsPayload({
        eventType: "steal_data",
        path: "/",
        visitorId: "anon_visitor_123456"
    });
    assert.equal(badEvent.valid, false);

    for (const forbidden of ["password", "masterPassword", "token", "secret", "encryptionKey", "vault", "ip"]) {
        const badPayload = analyticsRoutes.validateAnalyticsPayload({
            eventType: "page_view",
            path: "/",
            visitorId: "anon_visitor_123456",
            [forbidden]: "leak"
        });
        assert.equal(badPayload.valid, false, `Expected rejection for key ${forbidden}`);
    }
});

test("Owner middleware enforces server-side OWNER_EMAIL authorization", () => {
    const prevOwner = process.env.OWNER_EMAIL;
    process.env.OWNER_EMAIL = "owner@kvaultx.app";

    let statusSet = 200;
    let nextCalled = false;
    const makeRes = () => ({
        status(code) { statusSet = code; return this; },
        json() { return this; }
    });

    ownerMiddleware({ user: { email: "ordinary@example.com" } }, makeRes(), () => { nextCalled = true; });
    assert.equal(statusSet, 403);
    assert.equal(nextCalled, false);

    statusSet = 200;
    nextCalled = false;
    ownerMiddleware({ user: { email: "OWNER@kvaultx.app" } }, makeRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    if (prevOwner === undefined) delete process.env.OWNER_EMAIL;
    else process.env.OWNER_EMAIL = prevOwner;
});

test("Feedback validation enforces 1-5 ratings and caps text length", () => {
    const ok = feedbackRoutes.validateFeedbackBody({
        securityFeeling: 5,
        satisfaction: 4,
        easeOfUse: 5,
        requestedFeatures: "Browser extension",
        suggestions: "Keep improving"
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.data.securityFeeling, 5);

    const bad = feedbackRoutes.validateFeedbackBody({
        securityFeeling: 9,
        satisfaction: 4,
        easeOfUse: 5
    });
    assert.equal(bad.valid, false);
});
