const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");

const authController = require("../controllers/authController");
const User = require("../models/user");
const Session = require("../models/Session");

/**
 * Encode an EC P-256 SPKI public key into a WebAuthn COSE_Key (CBOR map):
 * { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x (32B), -3: y (32B) }
 */
function spkiToCoseP256(publicKeyObj) {
    const jwk = publicKeyObj.export({ format: "jwk" });
    const x = Buffer.from(jwk.x, "base64url");
    const y = Buffer.from(jwk.y, "base64url");

    return Buffer.concat([
        Buffer.from([0xa5]), // map(5)
        Buffer.from([0x01, 0x02]), // 1: 2 (kty: EC2)
        Buffer.from([0x03, 0x26]), // 3: -7 (alg: ES256)
        Buffer.from([0x20, 0x01]), // -1: 1 (crv: P-256)
        Buffer.from([0x21, 0x58, 0x20]), x, // -2: bstr(32) x
        Buffer.from([0x22, 0x58, 0x20]), y  // -3: bstr(32) y
    ]);
}

/**
 * Build a real WebAuthn assertion signed with ECDSA P-256 (ES256).
 */
function buildSignedAssertion({
    credentialId,
    privateKey,
    challenge,
    origin = "http://localhost:5000",
    rpId = "localhost",
    counter = 1,
    flags = 0x05 // UP (0x01) + UV (0x04)
}) {
    const rpIdHash = crypto.createHash("sha256").update(rpId).digest();
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(counter, 0);
    const authData = Buffer.concat([rpIdHash, Buffer.from([flags]), counterBuf]);

    const clientDataObj = {
        type: "webauthn.get",
        challenge,
        origin,
        crossOrigin: false
    };
    const clientDataJSON = Buffer.from(JSON.stringify(clientDataObj), "utf8");
    const clientDataHash = crypto.createHash("sha256").update(clientDataJSON).digest();

    const signPayload = Buffer.concat([authData, clientDataHash]);
    const signature = crypto.sign("sha256", signPayload, privateKey);

    return {
        id: credentialId,
        rawId: credentialId,
        type: "public-key",
        response: {
            authenticatorData: authData.toString("base64url"),
            clientDataJSON: clientDataJSON.toString("base64url"),
            signature: signature.toString("base64url"),
            userHandle: null
        }
    };
}

function makeMockRes() {
    return {
        statusCode: 200,
        body: null,
        cookies: {},
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(payload) {
            this.body = payload;
            return this;
        },
        cookie(name, val) {
            this.cookies[name] = val;
        }
    };
}

test("WebAuthn v13 login flow: real ECDSA P-256 assertion, counter update, and all failure cases", async () => {
    const origJwtSecret = process.env.JWT_SECRET;
    const origRefreshSecret = process.env.JWT_REFRESH_SECRET;
    const origRpId = process.env.RP_ID;
    const origRpOrigin = process.env.RP_ORIGIN;

    process.env.JWT_SECRET = "test_jwt_secret_at_least_16_chars_long";
    process.env.JWT_REFRESH_SECRET = "test_refresh_secret_at_least_16_chars";
    process.env.RP_ID = "localhost";
    process.env.RP_ORIGIN = "http://localhost:5000";

    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const cosePubKey = spkiToCoseP256(publicKey);
    const credentialId = crypto.randomBytes(32).toString("base64url");

    const mockUser = {
        _id: "507f1f77bcf86cd799439011",
        name: "Passkey Tester",
        email: "passkey@example.com",
        isBlocked: false,
        blockToken: null,
        credentials: [
            {
                credentialID: credentialId,
                credentialPublicKey: cosePubKey.toString("base64url"),
                counter: 5,
                transports: ["internal"]
            }
        ],
        async save() { return this; }
    };

    const origUserFindOne = User.findOne;
    const origSessionCreate = Session.create;
    User.findOne = async ({ email }) => (email === mockUser.email ? mockUser : null);
    Session.create = async (doc) => ({
        _id: "507f1f77bcf86cd799439099",
        ...doc,
        async save() { return this; }
    });

    try {
        // 1. webauthnLoginChallenge returns Base64URLString id and userVerification: "required"
        const chalRes = makeMockRes();
        await authController.webauthnLoginChallenge({ body: { email: mockUser.email } }, chalRes);
        assert.equal(chalRes.statusCode, 200);
        assert.equal(chalRes.body.options.allowCredentials[0].id, credentialId);
        assert.equal(typeof chalRes.body.options.allowCredentials[0].id, "string");
        assert.equal(chalRes.body.options.userVerification, "required");

        const { options, challengeToken } = chalRes.body;

        // 2. Valid cryptographic assertion succeeds, updates counter (5 -> 6), and issues tokens
        const validAssertion = buildSignedAssertion({
            credentialId,
            privateKey,
            challenge: options.challenge,
            counter: 6
        });
        const okRes = makeMockRes();
        await authController.webauthnLoginVerify(
            { body: { assertionResponse: validAssertion, challengeToken }, headers: {}, ip: "127.0.0.1" },
            okRes
        );
        assert.equal(okRes.statusCode, 200);
        assert.ok(okRes.body.accessToken);
        assert.ok(okRes.body.refreshToken);
        assert.equal(mockUser.credentials[0].counter, 6);

        // 3. Reused challenge is rejected and issues no tokens
        const reuseRes = makeMockRes();
        await authController.webauthnLoginVerify(
            { body: { assertionResponse: validAssertion, challengeToken }, headers: {}, ip: "127.0.0.1" },
            reuseRes
        );
        assert.equal(reuseRes.statusCode, 400);
        assert.equal(reuseRes.body.accessToken, undefined);

        // Helper to mint a fresh challenge for each negative test
        async function getFreshChallenge() {
            const r = makeMockRes();
            await authController.webauthnLoginChallenge({ body: { email: mockUser.email } }, r);
            return r.body;
        }

        // 4. Invalid signature rejected (no tokens)
        const f1 = await getFreshChallenge();
        const badSigAssertion = buildSignedAssertion({ credentialId, privateKey, challenge: f1.options.challenge, counter: 7 });
        badSigAssertion.response.signature = crypto.randomBytes(64).toString("base64url");
        const rSig = makeMockRes();
        await authController.webauthnLoginVerify({ body: { assertionResponse: badSigAssertion, challengeToken: f1.challengeToken }, headers: {} }, rSig);
        assert.equal(rSig.statusCode, 400);
        assert.equal(rSig.body.accessToken, undefined);

        // 5. Incorrect challenge rejected (no tokens)
        const f2 = await getFreshChallenge();
        const badChalAssertion = buildSignedAssertion({ credentialId, privateKey, challenge: "wrong_challenge_value", counter: 7 });
        const rChal = makeMockRes();
        await authController.webauthnLoginVerify({ body: { assertionResponse: badChalAssertion, challengeToken: f2.challengeToken }, headers: {} }, rChal);
        assert.equal(rChal.statusCode, 400);
        assert.equal(rChal.body.accessToken, undefined);

        // 6. Expired challengeToken rejected (no tokens)
        const expTok = jwt.sign({ challenge: "exp_ch", email: mockUser.email, userId: mockUser._id }, process.env.JWT_SECRET, { expiresIn: -10 });
        const rExp = makeMockRes();
        await authController.webauthnLoginVerify({ body: { assertionResponse: validAssertion, challengeToken: expTok }, headers: {} }, rExp);
        assert.equal(rExp.statusCode, 400);
        assert.equal(rExp.body.accessToken, undefined);

        // 7. Incorrect origin rejected (no tokens)
        const f3 = await getFreshChallenge();
        const badOrigAssertion = buildSignedAssertion({ credentialId, privateKey, challenge: f3.options.challenge, origin: "https://evil.example.com", counter: 7 });
        const rOrig = makeMockRes();
        await authController.webauthnLoginVerify({ body: { assertionResponse: badOrigAssertion, challengeToken: f3.challengeToken }, headers: {} }, rOrig);
        assert.equal(rOrig.statusCode, 400);
        assert.equal(rOrig.body.accessToken, undefined);

        // 8. Incorrect RP ID rejected (no tokens)
        const f4 = await getFreshChallenge();
        const badRpAssertion = buildSignedAssertion({ credentialId, privateKey, challenge: f4.options.challenge, rpId: "evil.com", counter: 7 });
        const rRp = makeMockRes();
        await authController.webauthnLoginVerify({ body: { assertionResponse: badRpAssertion, challengeToken: f4.challengeToken }, headers: {} }, rRp);
        assert.equal(rRp.statusCode, 400);
        assert.equal(rRp.body.accessToken, undefined);

        // 9. Wrong credential ID rejected (no tokens)
        const f5 = await getFreshChallenge();
        const wrongCredAssertion = buildSignedAssertion({ credentialId: "wrong_cred_id", privateKey, challenge: f5.options.challenge, counter: 7 });
        const rCred = makeMockRes();
        await authController.webauthnLoginVerify({ body: { assertionResponse: wrongCredAssertion, challengeToken: f5.challengeToken }, headers: {} }, rCred);
        assert.equal(rCred.statusCode, 400);
        assert.equal(rCred.body.accessToken, undefined);

        // 10. Stale/cloned counter (<= stored counter 6) rejected (no tokens)
        const f6 = await getFreshChallenge();
        const staleCounterAssertion = buildSignedAssertion({ credentialId, privateKey, challenge: f6.options.challenge, counter: 6 });
        const rCounter = makeMockRes();
        await authController.webauthnLoginVerify({ body: { assertionResponse: staleCounterAssertion, challengeToken: f6.challengeToken }, headers: {} }, rCounter);
        assert.equal(rCounter.statusCode, 400);
        assert.equal(rCounter.body.accessToken, undefined);

        // 11. Blocked account rejected (403, no tokens)
        const f7 = await getFreshChallenge();
        mockUser.isBlocked = true;
        const blockedAssertion = buildSignedAssertion({ credentialId, privateKey, challenge: f7.options.challenge, counter: 8 });
        const rBlocked = makeMockRes();
        await authController.webauthnLoginVerify({ body: { assertionResponse: blockedAssertion, challengeToken: f7.challengeToken }, headers: {} }, rBlocked);
        assert.equal(rBlocked.statusCode, 403);
        assert.equal(rBlocked.body.accessToken, undefined);
    } finally {
        User.findOne = origUserFindOne;
        Session.create = origSessionCreate;
        if (origJwtSecret === undefined) delete process.env.JWT_SECRET; else process.env.JWT_SECRET = origJwtSecret;
        if (origRefreshSecret === undefined) delete process.env.JWT_REFRESH_SECRET; else process.env.JWT_REFRESH_SECRET = origRefreshSecret;
        if (origRpId === undefined) delete process.env.RP_ID; else process.env.RP_ID = origRpId;
        if (origRpOrigin === undefined) delete process.env.RP_ORIGIN; else process.env.RP_ORIGIN = origRpOrigin;
    }
});
