/* =========================================================
   AUTH.JS - SecureVault AI Authentication Controller
========================================================= */

let isStrongPassword = false;
window.currentCaptchaToken = "";

const API_AUTH_URL = typeof BASE_API_URL !== "undefined" 
    ? `${BASE_API_URL}/auth` 
    : (window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1" ? "http://localhost:5000/api/auth" : "/api/auth");

/**
 * Loads a fresh CAPTCHA and token from the backend
 */
async function loadBackendCaptcha() {
    const captchaTextEl = document.querySelector("#captchaText");
    const captchaInputEl = document.querySelector("#captchaInput");
    if (!captchaTextEl) return;

    try {
        const res = await fetch(`${API_AUTH_URL}/captcha`);
        if (res.ok) {
            const data = await res.json();
            captchaTextEl.textContent = data.captchaText;
            window.currentCaptchaToken = data.captchaToken;
            if (captchaInputEl) {
                captchaInputEl.value = "";
            }
        } else {
            captchaTextEl.textContent = "ERR";
        }
    } catch (e) {
        console.error("Failed to load backend CAPTCHA:", e);
        captchaTextEl.textContent = "FAIL";
    }
}

/* =========================================================
   DOM READY INITIALIZATION
========================================================= */
document.addEventListener("DOMContentLoaded", () => {

    /* ---------- THEME ---------- */
    if (localStorage.getItem("theme") === "dark") {
        document.body.classList.add("dark-mode");
    }

    /* ---------- CAPTCHA INIT ---------- */
    loadBackendCaptcha();

    const reloadCaptchaBtn = document.querySelector("#reloadCaptcha");
    if (reloadCaptchaBtn) {
        reloadCaptchaBtn.addEventListener("click", () => {
            loadBackendCaptcha();
        });
    }

    /* ---------- PASSWORD STRENGTH CHECK ---------- */
    const signupPass = document.querySelector("#signupPassword");
    const strengthText = document.querySelector("#passwordStrength");
    const toggleSignPass = document.querySelector("#toggleSignPass");

    signupPass?.addEventListener("input", () => {
        const v = signupPass.value;
        isStrongPassword =
            v.length >= 8 &&
            /[A-Z]/.test(v) &&
            /[0-9]/.test(v) &&
            /[^A-Za-z0-9]/.test(v);

        if (strengthText) {
            strengthText.textContent = isStrongPassword ? "✅ Strong Password" : "❌ Password must be >= 8 chars with uppercase, number & symbol";
            strengthText.style.color = isStrongPassword ? "#34e89e" : "#ff6b6b";
        }
    });

    toggleSignPass?.addEventListener("click", () => {
        signupPass.type = signupPass.type === "password" ? "text" : "password";
    });

    /* ---------- TOGGLE LOGIN PASSWORD EYE ---------- */
    const toggleLoginPass = document.querySelector("#toggleLoginPass");
    const loginPasswordInput = document.querySelector("#loginPassword");

    if (toggleLoginPass && loginPasswordInput) {
        toggleLoginPass.addEventListener("click", function () {
            if (loginPasswordInput.type === "password") {
                loginPasswordInput.type = "text";
                toggleLoginPass.textContent = "🙈";
            } else {
                loginPasswordInput.type = "password";
                toggleLoginPass.textContent = "👁";
            }
        });
    }

    /* ---------- SIGNUP HANDLER ---------- */
    const signupBtn = document.querySelector("#signupBtn");
    if (signupBtn) {
        signupBtn.addEventListener("click", async (e) => {
            e.preventDefault();
            const agreeTerms = document.querySelector("#agreeTerms");
            if (agreeTerms && !agreeTerms.checked) {
                return alert("Please agree to the Terms of Service & Privacy Policy to continue");
            }

            const name = document.querySelector("#signupName")?.value.trim();
            const email = document.querySelector("#signupEmail")?.value.trim();
            const password = document.querySelector("#signupPassword")?.value.trim();

            if (!name || !email || !password) return alert("Please fill in all fields (Full Name, Email, and Password).");
            if (!isStrongPassword) return alert("Please use a strong password (at least 8 characters with 1 uppercase letter, 1 number, and 1 special symbol).");

            try {
                signupBtn.disabled = true;
                signupBtn.textContent = "Creating Account...";

                const res = await fetch(`${API_AUTH_URL}/signup`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ name, email, password })
                });

                const data = await res.json();
                if (!res.ok) {
                    alert(data.message || "Signup failed. Please try again.");
                    return;
                }

                if (typeof window.kvaultxTrack === "function") {
                    window.kvaultxTrack("signup_conversion", "/signup.html");
                }
                alert("🎉 Account created successfully! Please log in.");
                window.location.href = "login.html";
            } catch (err) {
                console.error("Signup Error:", err);
                alert("Server connection error. Is the backend server running?");
            } finally {
                signupBtn.disabled = false;
                signupBtn.textContent = "Create Account";
            }
        });
    }

    /* ---------- LOGIN HANDLER ---------- */
    const loginBtn = document.querySelector("#loginBtn");
    if (loginBtn) {
        loginBtn.addEventListener("click", async (e) => {
            e.preventDefault();
            const email = document.querySelector("#loginEmail")?.value.trim();
            const password = document.querySelector("#loginPassword")?.value.trim();
            const captchaInput = document.querySelector("#captchaInput")?.value.trim();
            const mfaCode = document.querySelector("#mfaCode")?.value.trim();
            const captchaToken = window.currentCaptchaToken;

            if (!email || !password) return alert("Please enter both Email and Password.");
            if (!captchaInput) return alert("Please enter the security CAPTCHA code.");

            try {
                loginBtn.disabled = true;
                loginBtn.textContent = "Logging in...";

                const payload = { 
                    email, 
                    password, 
                    captchaInput, 
                    captchaText: captchaInput, 
                    captchaToken 
                };
                if (mfaCode) payload.mfaCode = mfaCode;
                if (window.pendingMfaToken) payload.mfaChallengeToken = window.pendingMfaToken;

                const res = await fetch(`${API_AUTH_URL}/login`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(payload)
                });

                const data = await res.json();

                if (!res.ok) {
                    alert(data.message || "Login failed. Please check your credentials.");
                    loadBackendCaptcha();
                    return;
                }

                if (data.mfaRequired) {
                    if (data.mfaChallengeToken) {
                        window.pendingMfaToken = data.mfaChallengeToken;
                    }
                    if (data.mfaType === "webauthn_passkey") {
                        const loginModal = document.getElementById("loginQrModal");
                        if (loginModal) {
                            loginModal.style.display = "none";
                            loginModal.style.visibility = "hidden";
                            loginModal.classList.add("hidden");
                        }
                        alert("🔑 Passkey 2FA Protection Active: Please authenticate using your device Passkey (Windows Hello / PIN / Fingerprint).");
                        if (typeof loginWithPasskey === "function") {
                            loginWithPasskey();
                        }
                        return;
                    }

                    const mfaGroup = document.querySelector("#mfaGroup");
                    const mfaLabel = document.querySelector("label[for='mfaCode']");
                    const mfaInput = document.querySelector("#mfaCode");

                    if (mfaGroup) mfaGroup.style.display = "block";

                    if (data.mfaType === "email_otp") {
                        let msg = "📧 2-Factor Authentication Required: A 6-digit OTP verification code has been generated & sent to your email address!";
                        if (data.demoOtp) {
                            msg += `\n\n🔑 Verification Code: ${data.demoOtp}`;
                        }
                        alert(msg);
                        if (mfaLabel) mfaLabel.textContent = `Email OTP Code ${data.demoOtp ? '(Code: ' + data.demoOtp + ')' : '(Sent to email)'}`;
                    } else {
                        if (mfaLabel) mfaLabel.textContent = "Authenticator App 2FA Code";
                        if (typeof showLoginQrScanner === "function") {
                            showLoginQrScanner();
                        }
                    }

                    if (mfaInput) mfaInput.focus();
                    return;
                }

                // Store tokens and user details in localStorage
                if (data.accessToken && data.accessToken !== "undefined") {
                    localStorage.setItem("accessToken", data.accessToken);
                    localStorage.setItem("refreshToken", data.refreshToken || "");
                    localStorage.setItem("user", JSON.stringify(data.user || {}));

                    window.location.href = "/pages/dashboard.html";
                } else {
                    alert(data.message || "Login failed: No access token received.");
                }
            } catch (err) {
                console.error("Login Error:", err);
                alert("Server connection error. Is the backend server running?");
            } finally {
                loginBtn.disabled = false;
                loginBtn.textContent = "Login";
            }
        });

        const loginForm = document.querySelector("#loginForm");
        if (loginForm) {
            loginForm.addEventListener("submit", (e) => {
                e.preventDefault();
                loginBtn.click();
            });
        }
    }

    /* ---------- FORGOT PASSWORD – SEND OTP ---------- */
    const sendOtpBtn = document.querySelector("#sendOtpBtn");
    if (sendOtpBtn) {
        sendOtpBtn.addEventListener("click", async () => {
            const mobileInput = document.querySelector("#forgotMobile");
            const email = mobileInput ? mobileInput.value.trim() : "";

            if (!email) return alert("Please enter your registered email address");

            try {
                sendOtpBtn.disabled = true;
                sendOtpBtn.textContent = "Sending...";

                const res = await fetch(`${API_AUTH_URL}/forgot-password`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ email })
                });

                const data = await res.json();
                if (!res.ok) {
                    alert(data.message || "Failed to send OTP.");
                } else {
                    if (otpInput) {
                        otpInput.value = "";
                    }
                    alert(data.message || `📧 OTP verification code sent to ${email}! Check your Inbox & Spam folder.`);
                }
            } catch (e) {
                console.error("Send OTP Error:", e);
                alert("Error connecting to server.");
            } finally {
                sendOtpBtn.disabled = false;
                sendOtpBtn.textContent = "⚡ Send OTP";
            }
        });
    }

    /* ---------- RESET PASSWORD HANDLER ---------- */
    const resetPassBtn = document.querySelector("#resetPassBtn");
    if (resetPassBtn) {
        resetPassBtn.addEventListener("click", async () => {
            const mobileInput = document.querySelector("#forgotMobile");
            const email = mobileInput ? mobileInput.value.trim() : "";
            const otp = document.querySelector("#otpInput")?.value.trim();
            const newPassword = document.querySelector("#newPassword")?.value.trim();

            if (!email || !otp || !newPassword) {
                return alert("Please fill in Email, OTP code, and your New Chosen Password.");
            }

            try {
                resetPassBtn.disabled = true;
                resetPassBtn.textContent = "Resetting...";

                const res = await fetch(`${API_AUTH_URL}/reset-password`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ email, otp, newPassword })
                });

                const data = await res.json();
                if (!res.ok) {
                    alert(data.message || "Failed to reset password.");
                } else {
                    alert("🔑 Password updated successfully! You can now log in with your new password.");
                    const targetLogin = window.location.pathname.includes("/pages/") ? "login.html" : "pages/login.html";
                    window.location.href = targetLogin;
                }
            } catch (e) {
                console.error("Reset Password Error:", e);
                alert("Error connecting to server.");
            } finally {
                resetPassBtn.disabled = false;
                resetPassBtn.textContent = "Reset Password";
            }
        });
    }
});

let isPasskeyPromptActive = false;

function _bufToB64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let bin = "";
    for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function _b64UrlToBuf(b64url) {
    const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
    const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
}

/**
 * Handle Login via Server-Verified WebAuthn Passkey Assertion
 */
async function loginWithPasskey() {
    if (isPasskeyPromptActive) {
        console.log("Passkey prompt already open. Suppressing duplicate trigger.");
        return;
    }
    isPasskeyPromptActive = true;

    try {
        const emailInput = document.querySelector("#loginEmail");
        const email = emailInput ? emailInput.value.trim() : "";

        if (!email) {
            alert("Please enter your email address first to sign in with your Passkey.");
            return;
        }

        if (!window.PublicKeyCredential || typeof navigator.credentials.get !== "function") {
            alert("Passkey authentication is not supported by your current browser.");
            return;
        }

        // 1. Request server-generated single-use WebAuthn challenge
        const chalRes = await fetch(`${API_AUTH_URL}/webauthn/login-challenge`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "include",
            body: JSON.stringify({ email })
        });
        const chalData = await chalRes.json();
        if (!chalRes.ok || !chalData.options || !chalData.challengeToken) {
            alert(chalData.message || "Unable to start Passkey authentication.");
            return;
        }

        const publicKeyOptions = {
            ...chalData.options,
            challenge: _b64UrlToBuf(chalData.options.challenge),
            allowCredentials: (chalData.options.allowCredentials || []).map((c) => ({
                ...c,
                id: _b64UrlToBuf(c.id)
            }))
        };

        // 2. Prompt user authenticator for cryptographic assertion
        const credential = await navigator.credentials.get({ publicKey: publicKeyOptions });
        if (!credential) {
            alert("Passkey authentication was cancelled.");
            return;
        }

        const assertionResponse = {
            id: credential.id,
            rawId: _bufToB64Url(credential.rawId),
            type: credential.type,
            response: {
                authenticatorData: _bufToB64Url(credential.response.authenticatorData),
                clientDataJSON: _bufToB64Url(credential.response.clientDataJSON),
                signature: _bufToB64Url(credential.response.signature),
                userHandle: credential.response.userHandle ? _bufToB64Url(credential.response.userHandle) : null
            }
        };

        // 3. Verify assertion server-side before issuing any session
        const verifyRes = await fetch(`${API_AUTH_URL}/webauthn/login-verify`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "include",
            body: JSON.stringify({
                assertionResponse,
                challengeToken: chalData.challengeToken
            })
        });

        const verifyData = await verifyRes.json();
        if (!verifyRes.ok || !verifyData.accessToken) {
            alert(verifyData.message || "Passkey verification failed. Access denied.");
            return;
        }

        localStorage.setItem("accessToken", verifyData.accessToken);
        localStorage.setItem("refreshToken", verifyData.refreshToken || "");
        localStorage.setItem("user", JSON.stringify(verifyData.user || {}));

        alert("🔑 Passkey Verified! Redirecting to Dashboard...");
        window.location.href = "dashboard.html";
    } catch (err) {
        console.error("Passkey authentication error:", err);
        if (err.name !== "NotAllowedError" && err.name !== "InvalidStateError") {
            alert("Passkey authentication failed: " + (err.message || "Unknown error"));
        }
    } finally {
        isPasskeyPromptActive = false;
    }
}