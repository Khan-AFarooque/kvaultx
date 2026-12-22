/* =========================================================
   KVaultX Public Password Strength Checker
   100% Client-Side Analysis — Zero Network Requests
   ========================================================= */

(function (root) {
    "use strict";

    const COMMON_PASSWORDS = new Set([
        "password", "123456", "12345678", "123456789", "qwerty", "abc123",
        "password1", "111111", "123123", "admin", "letmein", "welcome",
        "monkey", "dragon", "master", "sunshine", "princess", "football",
        "iloveyou", "passw0rd", "qwerty123", "admin123", "000000", "zaq12wsx"
    ]);

    const KEYBOARD_PATTERNS = [
        "qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz2wsx", "qwertyuiop",
        "asdfghjkl", "zxcvbnm", "poiuyt", "lkjhgf", "mnbvcx"
    ];

    function hasSequentialChars(str) {
        const lower = str.toLowerCase();
        if (lower.length < 4) return false;
        let asc = 1;
        let desc = 1;
        for (let i = 1; i < lower.length; i++) {
            const prev = lower.charCodeAt(i - 1);
            const curr = lower.charCodeAt(i);
            const isAlphaNum = /[a-z0-9]/.test(lower[i]) && /[a-z0-9]/.test(lower[i - 1]);
            if (isAlphaNum && curr === prev + 1) {
                asc++;
                desc = 1;
            } else if (isAlphaNum && curr === prev - 1) {
                desc++;
                asc = 1;
            } else {
                asc = 1;
                desc = 1;
            }
            if (asc >= 4 || desc >= 4) return true;
        }
        return false;
    }

    function hasRepeatedChars(str) {
        if (/(.)\1{2,}/.test(str)) return true;
        if (/(.{2,4})\1{2,}/.test(str)) return true;
        return false;
    }

    function hasKeyboardPattern(str) {
        const lower = str.toLowerCase();
        return KEYBOARD_PATTERNS.some((pattern) => lower.includes(pattern));
    }

    function hasPredictableDate(str) {
        // Years 1950-2039 or 6/8-digit date-like sequences
        if (/(?:19[5-9]\d|20[0-3]\d)/.test(str)) return true;
        if (/\b\d{2}[/-]\d{2}[/-]\d{2,4}\b/.test(str)) return true;
        return false;
    }

    function analyzePassword(pwd) {
        if (!pwd) {
            return {
                rating: "Empty",
                score: 0,
                percent: 0,
                color: "#64748b",
                entropyBits: 0,
                findings: [],
                recommendations: ["Enter a password above to run a local strength analysis."]
            };
        }

        const lower = pwd.toLowerCase();
        const findings = [];
        const recommendations = [];

        const hasUpper = /[A-Z]/.test(pwd);
        const hasLower = /[a-z]/.test(pwd);
        const hasDigits = /[0-9]/.test(pwd);
        const hasSymbols = /[^A-Za-z0-9]/.test(pwd);

        let poolSize = 0;
        if (hasUpper) poolSize += 26;
        if (hasLower) poolSize += 26;
        if (hasDigits) poolSize += 10;
        if (hasSymbols) poolSize += 32;

        const uniqueChars = new Set(pwd).size;
        const entropyBits = poolSize > 0 ? Math.round(pwd.length * Math.log2(poolSize)) : 0;

        let score = 0;
        if (pwd.length >= 8) score += 15;
        if (pwd.length >= 12) score += 20;
        if (pwd.length >= 16) score += 15;
        if (hasUpper) score += 10;
        if (hasLower) score += 10;
        if (hasDigits) score += 10;
        if (hasSymbols) score += 15;
        if (uniqueChars >= Math.min(pwd.length, 10)) score += 5;

        const isCommon = COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(lower.replace(/[^a-z0-9]/g, ""));
        if (isCommon) {
            score = Math.min(score, 15);
            findings.push("Matches a widely known common password.");
            recommendations.push("Replace this immediately with a unique, randomly generated password.");
        }

        if (hasRepeatedChars(pwd)) {
            score -= 20;
            findings.push("Contains repeated characters or short repeating blocks (e.g., 'aaa' or '123123').");
            recommendations.push("Avoid repeating the same character or pattern multiple times.");
        }

        if (hasSequentialChars(pwd)) {
            score -= 20;
            findings.push("Contains sequential characters (e.g., '1234' or 'abcd').");
            recommendations.push("Break up predictable alphabetical or numerical sequences.");
        }

        if (hasKeyboardPattern(pwd)) {
            score -= 20;
            findings.push("Contains a common keyboard walk pattern (e.g., 'qwerty' or 'asdfgh').");
            recommendations.push("Avoid adjacent keyboard rows or column patterns.");
        }

        if (hasPredictableDate(pwd)) {
            score -= 12;
            findings.push("Contains a predictable year or date pattern.");
            recommendations.push("Remove birth years, anniversaries, or calendar dates.");
        }

        if (pwd.length < 12) {
            recommendations.push("Use at least 12–16 characters for stronger resistance against brute-force guessing.");
        }
        if (!hasUpper) recommendations.push("Add uppercase letters (A–Z).");
        if (!hasLower) recommendations.push("Add lowercase letters (a–z).");
        if (!hasDigits) recommendations.push("Add numbers (0–9).");
        if (!hasSymbols) recommendations.push("Add special symbols (e.g., !@#$%^&*).");

        score = Math.max(5, Math.min(100, score));

        let rating = "Weak";
        let color = "#f43f5e";
        if (score >= 85 && !isCommon && pwd.length >= 14) {
            rating = "Very Strong";
            color = "#00d2ff";
        } else if (score >= 65 && !isCommon) {
            rating = "Strong";
            color = "#10b981";
        } else if (score >= 40 && !isCommon) {
            rating = "Moderate";
            color = "#f59e0b";
        }

        if (!findings.length && rating === "Very Strong") {
            findings.push("No common dictionary, sequence, keyboard, or date patterns detected.");
        }
        if (!recommendations.length) {
            recommendations.push("Looks solid! Make sure this password is unique and not reused on any other site.");
        }

        return {
            rating,
            score,
            percent: score,
            color,
            entropyBits,
            findings,
            recommendations
        };
    }

    if (typeof module !== "undefined" && module.exports) {
        module.exports = {
            analyzePassword,
            hasSequentialChars,
            hasRepeatedChars,
            hasKeyboardPattern,
            hasPredictableDate
        };
    }

    if (typeof document !== "undefined") {
        document.addEventListener("DOMContentLoaded", () => {
            const input = document.getElementById("checkerInput");
            const toggleBtn = document.getElementById("toggleVisibilityBtn");
            const clearBtn = document.getElementById("clearCheckerBtn");
            const barFill = document.getElementById("checkerBarFill");
            const ratingLabel = document.getElementById("checkerRatingLabel");
            const entropyLabel = document.getElementById("checkerEntropyLabel");
            const findingsList = document.getElementById("findingsList");
            const recsList = document.getElementById("recommendationsList");

            if (!input) return;

            function renderList(el, items) {
                el.innerHTML = "";
                items.forEach((text) => {
                    const li = document.createElement("li");
                    li.textContent = text;
                    el.appendChild(li);
                });
            }

            function update() {
                const res = analyzePassword(input.value);
                barFill.style.width = `${res.percent}%`;
                barFill.style.backgroundColor = res.color;
                ratingLabel.textContent = `Rating: ${res.rating}`;
                entropyLabel.textContent = `Estimated pool entropy: ~${res.entropyBits} bits`;
                renderList(findingsList, res.findings.length ? res.findings : ["No obvious pattern weaknesses detected so far."]);
                renderList(recsList, res.recommendations);
            }

            function clearAll() {
                input.value = "";
                input.type = "password";
                if (toggleBtn) toggleBtn.textContent = "Show";
                update();
            }

            input.addEventListener("input", update);

            if (toggleBtn) {
                toggleBtn.addEventListener("click", () => {
                    const isHidden = input.type === "password";
                    input.type = isHidden ? "text" : "password";
                    toggleBtn.textContent = isHidden ? "Hide" : "Show";
                });
            }

            if (clearBtn) {
                clearBtn.addEventListener("click", clearAll);
            }

            window.addEventListener("pagehide", clearAll);
            window.addEventListener("beforeunload", clearAll);

            update();
        });
    }
})(typeof window !== "undefined" ? window : globalThis);
