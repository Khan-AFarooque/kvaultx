/* =========================================================
   KVaultX Public Password Generator
   100% Client-Side using Web Crypto API + Rejection Sampling
   ========================================================= */

(function (root) {
    "use strict";

    const CHARSETS = {
        upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        lower: "abcdefghijklmnopqrstuvwxyz",
        numbers: "0123456789",
        symbols: "!@#$%^&*()-_=+[]{}|;:,.<>?"
    };

    const AMBIGUOUS_REGEX = /[0Oo1lI|]/g;

    function getCrypto() {
        if (typeof globalThis !== "undefined" && globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
            return globalThis.crypto;
        }
        if (typeof require === "function") {
            return require("node:crypto").webcrypto;
        }
        throw new Error("Web Crypto API is not available in this environment.");
    }

    /**
     * Unbiased random integer in [0, max) using rejection sampling.
     */
    function cryptoRandomInt(max) {
        if (!Number.isInteger(max) || max <= 0) {
            throw new Error("max must be a positive integer");
        }
        const cryptoApi = getCrypto();
        const range = 0x100000000; // 2^32
        const maxValid = Math.floor(range / max) * max;
        const buf = new Uint32Array(1);

        while (true) {
            cryptoApi.getRandomValues(buf);
            if (buf[0] < maxValid) {
                return buf[0] % max;
            }
        }
    }

    function buildCharsets(options) {
        const sets = [];
        const filter = (str) => (options.excludeAmbiguous ? str.replace(AMBIGUOUS_REGEX, "") : str);

        if (options.upper) sets.push(filter(CHARSETS.upper));
        if (options.lower) sets.push(filter(CHARSETS.lower));
        if (options.numbers) sets.push(filter(CHARSETS.numbers));
        if (options.symbols) sets.push(filter(CHARSETS.symbols));

        const nonEmptySets = sets.filter((s) => s.length > 0);
        const pool = nonEmptySets.join("");
        return { sets: nonEmptySets, pool };
    }

    function shuffleArray(arr) {
        for (let i = arr.length - 1; i > 0; i--) {
            const j = cryptoRandomInt(i + 1);
            const tmp = arr[i];
            arr[i] = arr[j];
            arr[j] = tmp;
        }
        return arr;
    }

    function generatePassword(options = {}) {
        const length = Math.min(64, Math.max(8, Number(options.length) || 16));
        const normalized = {
            upper: options.upper !== false,
            lower: options.lower !== false,
            numbers: options.numbers !== false,
            symbols: options.symbols !== false,
            excludeAmbiguous: Boolean(options.excludeAmbiguous)
        };

        const { sets, pool } = buildCharsets(normalized);
        if (!pool.length) {
            throw new Error("Select at least one character type.");
        }

        const chars = [];
        // Guarantee at least one character from each enabled set when length permits
        for (let i = 0; i < sets.length && chars.length < length; i++) {
            const set = sets[i];
            chars.push(set[cryptoRandomInt(set.length)]);
        }

        while (chars.length < length) {
            chars.push(pool[cryptoRandomInt(pool.length)]);
        }

        return shuffleArray(chars).join("");
    }

    function generateMultiplePasswords(count, options) {
        const safeCount = Math.min(10, Math.max(1, Number(count) || 1));
        const results = [];
        for (let i = 0; i < safeCount; i++) {
            results.push(generatePassword(options));
        }
        return results;
    }

    function calculateEntropyAndStrength(password, poolSize) {
        if (!password) {
            return { entropyBits: 0, label: "Weak", percent: 0, color: "#f43f5e" };
        }
        const effectivePool = poolSize > 1 ? poolSize : 26;
        const entropyBits = Math.round(password.length * Math.log2(effectivePool));

        if (entropyBits < 45) {
            return { entropyBits, label: "Weak", percent: 25, color: "#f43f5e" };
        }
        if (entropyBits < 65) {
            return { entropyBits, label: "Moderate", percent: 55, color: "#f59e0b" };
        }
        if (entropyBits < 90) {
            return { entropyBits, label: "Strong", percent: 80, color: "#10b981" };
        }
        return { entropyBits, label: "Very Strong", percent: 100, color: "#00d2ff" };
    }

    if (typeof module !== "undefined" && module.exports) {
        module.exports = {
            cryptoRandomInt,
            buildCharsets,
            generatePassword,
            generateMultiplePasswords,
            calculateEntropyAndStrength
        };
    }

    // Browser UI wiring
    if (typeof document !== "undefined") {
        document.addEventListener("DOMContentLoaded", () => {
            const lengthSlider = document.getElementById("lengthSlider");
            const lengthVal = document.getElementById("lengthValue");
            const countSlider = document.getElementById("countSlider");
            const countVal = document.getElementById("countValue");

            const optUpper = document.getElementById("optUpper");
            const optLower = document.getElementById("optLower");
            const optNumbers = document.getElementById("optNumbers");
            const optSymbols = document.getElementById("optSymbols");
            const optAmbiguous = document.getElementById("optAmbiguous");

            const primaryOutput = document.getElementById("primaryPassword");
            const generateBtn = document.getElementById("generateBtn");
            const copyPrimaryBtn = document.getElementById("copyPrimaryBtn");
            const bulkList = document.getElementById("bulkList");
            const statusToast = document.getElementById("statusToast");

            const strengthFill = document.getElementById("strengthBarFill");
            const strengthLabel = document.getElementById("strengthLabel");
            const entropyLabel = document.getElementById("entropyLabel");

            if (!primaryOutput) return;

            let clipboardTimer = null;

            function getOptions() {
                return {
                    length: Number(lengthSlider.value),
                    upper: optUpper.checked,
                    lower: optLower.checked,
                    numbers: optNumbers.checked,
                    symbols: optSymbols.checked,
                    excludeAmbiguous: optAmbiguous.checked
                };
            }

            function setStatus(message, isError = false) {
                statusToast.textContent = message;
                statusToast.classList.toggle("status-error", isError);
            }

            function copyWithAutoClear(text) {
                if (!text || !navigator.clipboard) {
                    setStatus("Clipboard API unavailable in this browser context.", true);
                    return;
                }
                navigator.clipboard.writeText(text).then(() => {
                    setStatus("Copied to clipboard. Auto-clear scheduled in 30 seconds.");
                    if (clipboardTimer) clearTimeout(clipboardTimer);
                    clipboardTimer = setTimeout(() => {
                        navigator.clipboard.readText().then((current) => {
                            if (current === text) {
                                return navigator.clipboard.writeText("");
                            }
                        }).catch(() => {
                            navigator.clipboard.writeText("").catch(() => {});
                        });
                    }, 30000);
                }).catch(() => {
                    setStatus("Unable to copy automatically. Please copy manually.", true);
                });
            }

            function render() {
                const opts = getOptions();
                lengthVal.textContent = String(opts.length);
                countVal.textContent = String(countSlider.value);

                try {
                    const count = Number(countSlider.value);
                    const passwords = generateMultiplePasswords(count, opts);
                    const { pool } = buildCharsets(opts);

                    primaryOutput.value = passwords[0];
                    const strength = calculateEntropyAndStrength(passwords[0], pool.length);

                    strengthFill.style.width = `${strength.percent}%`;
                    strengthFill.style.backgroundColor = strength.color;
                    strengthLabel.textContent = `Strength: ${strength.label}`;
                    entropyLabel.textContent = `~${strength.entropyBits} bits of entropy`;

                    bulkList.innerHTML = "";
                    if (passwords.length > 1) {
                        passwords.forEach((pwd) => {
                            const row = document.createElement("div");
                            row.className = "bulk-row";

                            const span = document.createElement("span");
                            span.className = "bulk-pwd";
                            span.textContent = pwd;

                            const btn = document.createElement("button");
                            btn.type = "button";
                            btn.className = "btn-icon";
                            btn.textContent = "Copy";
                            btn.addEventListener("click", () => copyWithAutoClear(pwd));

                            row.appendChild(span);
                            row.appendChild(btn);
                            bulkList.appendChild(row);
                        });
                    }
                    setStatus("");
                } catch (err) {
                    primaryOutput.value = "";
                    bulkList.innerHTML = "";
                    strengthFill.style.width = "0%";
                    strengthLabel.textContent = "Strength: —";
                    entropyLabel.textContent = "0 bits of entropy";
                    setStatus(err.message, true);
                }
            }

            [lengthSlider, countSlider, optUpper, optLower, optNumbers, optSymbols, optAmbiguous].forEach((el) => {
                el.addEventListener("input", render);
                el.addEventListener("change", render);
            });

            generateBtn.addEventListener("click", render);
            copyPrimaryBtn.addEventListener("click", () => copyWithAutoClear(primaryOutput.value));

            // Clear sensitive outputs when leaving page
            window.addEventListener("pagehide", () => {
                primaryOutput.value = "";
                bulkList.innerHTML = "";
            });

            render();
        });
    }
})(typeof window !== "undefined" ? window : globalThis);
