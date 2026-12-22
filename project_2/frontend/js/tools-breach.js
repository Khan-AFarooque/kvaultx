/* =========================================================
   KVaultX Public Data Breach Checker
   Uses Have I Been Pwned k-Anonymity Range API (5-char prefix)
   ========================================================= */

(function (root) {
    "use strict";

    async function sha1Hex(text) {
        const encoder = new TextEncoder();
        const data = encoder.encode(text);

        let hashBuffer;
        if (typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.subtle) {
            hashBuffer = await globalThis.crypto.subtle.digest("SHA-1", data);
        } else if (typeof require === "function") {
            const nodeCrypto = require("node:crypto");
            return nodeCrypto.createHash("sha1").update(text, "utf8").digest("hex").toUpperCase();
        } else {
            throw new Error("Web Crypto API is unavailable in this browser.");
        }

        const bytes = new Uint8Array(hashBuffer);
        return Array.from(bytes)
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("")
            .toUpperCase();
    }

    function parseRangeResponse(responseText, suffix) {
        if (!responseText || !suffix) return 0;
        const target = suffix.toUpperCase();
        const lines = responseText.split(/\r?\n/);
        for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            const [hashSuffix, countStr] = trimmed.split(":");
            if (hashSuffix && hashSuffix.toUpperCase() === target) {
                const count = parseInt(countStr, 10);
                return Number.isFinite(count) ? count : 0;
            }
        }
        return 0;
    }

    async function checkPasswordBreach(password, fetchFn) {
        if (!password) {
            throw new Error("Please enter a password to check.");
        }

        const fetcher = fetchFn || (typeof fetch === "function" ? fetch.bind(globalThis) : null);
        if (!fetcher) {
            throw new Error("Fetch API is unavailable.");
        }

        const fullHash = await sha1Hex(password);
        const prefix = fullHash.slice(0, 5);
        const suffix = fullHash.slice(5);

        const res = await fetcher(`https://api.pwnedpasswords.com/range/${prefix}`, {
            method: "GET",
            headers: {
                "Add-Padding": "true"
            }
        });

        if (res.status === 429) {
            throw new Error("Rate limit reached by Have I Been Pwned API. Please wait a moment and try again.");
        }
        if (!res.ok) {
            throw new Error(`Breach lookup service returned HTTP ${res.status}. Please try again later.`);
        }

        const body = await res.text();
        const count = parseRangeResponse(body, suffix);

        return {
            prefix,
            breached: count > 0,
            count
        };
    }

    if (typeof module !== "undefined" && module.exports) {
        module.exports = {
            sha1Hex,
            parseRangeResponse,
            checkPasswordBreach
        };
    }

    if (typeof document !== "undefined") {
        document.addEventListener("DOMContentLoaded", () => {
            const form = document.getElementById("breachForm");
            const input = document.getElementById("breachInput");
            const toggleBtn = document.getElementById("toggleBreachVisBtn");
            const submitBtn = document.getElementById("breachSubmitBtn");
            const resultBox = document.getElementById("breachResult");

            if (!form || !input) return;

            function clearSensitive() {
                input.value = "";
                input.type = "password";
                if (toggleBtn) toggleBtn.textContent = "Show";
            }

            function renderResult(type, title, detail) {
                resultBox.innerHTML = "";
                resultBox.style.display = "block";
                resultBox.style.borderColor =
                    type === "danger" ? "rgba(244, 63, 94, 0.45)" :
                    type === "safe" ? "rgba(16, 185, 129, 0.45)" :
                    "rgba(245, 158, 11, 0.45)";
                resultBox.style.background =
                    type === "danger" ? "rgba(244, 63, 94, 0.08)" :
                    type === "safe" ? "rgba(16, 185, 129, 0.08)" :
                    "rgba(245, 158, 11, 0.08)";

                const heading = document.createElement("h2");
                heading.style.fontSize = "1.15rem";
                heading.style.marginBottom = "6px";
                heading.textContent = title;

                const p = document.createElement("p");
                p.style.color = "var(--text-secondary)";
                p.style.fontSize = "0.94rem";
                p.textContent = detail;

                resultBox.appendChild(heading);
                resultBox.appendChild(p);
            }

            if (toggleBtn) {
                toggleBtn.addEventListener("click", () => {
                    const isHidden = input.type === "password";
                    input.type = isHidden ? "text" : "password";
                    toggleBtn.textContent = isHidden ? "Hide" : "Show";
                });
            }

            form.addEventListener("submit", async (e) => {
                e.preventDefault();
                const candidate = input.value;
                if (!candidate) {
                    renderResult("warn", "Input Required", "Please enter a password to check against known breaches.");
                    return;
                }

                submitBtn.disabled = true;
                submitBtn.textContent = "Checking...";

                try {
                    const outcome = await checkPasswordBreach(candidate);
                    if (outcome.breached) {
                        renderResult(
                            "danger",
                            `⚠️ Found in ${outcome.count.toLocaleString()} Known Data Breaches`,
                            `Only SHA-1 prefix "${outcome.prefix}" was sent. This password has appeared in public credential dumps and should not be used anywhere.`
                        );
                    } else {
                        renderResult(
                            "safe",
                            "✓ Not Found in Pwned Passwords Dataset",
                            `Only SHA-1 prefix "${outcome.prefix}" was sent. Zero matches were found in this dataset—however, zero matches do not guarantee a password is strong or safe from unindexed breaches.`
                        );
                    }
                } catch (err) {
                    renderResult("warn", "Lookup Unavailable", err.message || "Network error while contacting Have I Been Pwned.");
                } finally {
                    clearSensitive();
                    submitBtn.disabled = false;
                    submitBtn.textContent = "Check Breaches";
                }
            });

            window.addEventListener("pagehide", () => {
                clearSensitive();
                resultBox.innerHTML = "";
                resultBox.style.display = "none";
            });
        });
    }
})(typeof window !== "undefined" ? window : globalThis);
