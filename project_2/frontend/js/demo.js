/* =========================================================
   KVaultX Interactive Sandbox Demo
   100% In-Memory Fictional Data + Educational AES-256-GCM
   Zero Backend / MongoDB / Auth / Storage Calls
   ========================================================= */

(function (root) {
    "use strict";

    function getSubtle() {
        if (typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.subtle) {
            return globalThis.crypto.subtle;
        }
        if (typeof require === "function") {
            return require("node:crypto").webcrypto.subtle;
        }
        throw new Error("Web Crypto SubtleCrypto is unavailable.");
    }

    function getRandomBytes(length) {
        const buf = new Uint8Array(length);
        if (typeof globalThis !== "undefined" && globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
            globalThis.crypto.getRandomValues(buf);
            return buf;
        }
        if (typeof require === "function") {
            return new Uint8Array(require("node:crypto").randomBytes(length));
        }
        throw new Error("Web Crypto getRandomValues is unavailable.");
    }

    function bytesToBase64(bytes) {
        if (typeof Buffer !== "undefined") {
            return Buffer.from(bytes).toString("base64");
        }
        let binary = "";
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    function base64ToBytes(b64) {
        if (typeof Buffer !== "undefined") {
            return new Uint8Array(Buffer.from(b64, "base64"));
        }
        const binary = atob(b64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    }

    async function generateDemoKey() {
        const subtle = getSubtle();
        return subtle.generateKey(
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    async function encryptAesGcm(key, plaintext) {
        const subtle = getSubtle();
        const iv = getRandomBytes(12); // Fresh 96-bit IV per operation
        const encoded = new TextEncoder().encode(plaintext);
        const cipherBuffer = await subtle.encrypt(
            { name: "AES-GCM", iv },
            key,
            encoded
        );
        return {
            ivBase64: bytesToBase64(iv),
            ciphertextBase64: bytesToBase64(new Uint8Array(cipherBuffer))
        };
    }

    async function decryptAesGcm(key, ivBase64, ciphertextBase64) {
        const subtle = getSubtle();
        const iv = base64ToBytes(ivBase64);
        const cipherBytes = base64ToBytes(ciphertextBase64);
        const plainBuffer = await subtle.decrypt(
            { name: "AES-GCM", iv },
            key,
            cipherBytes
        );
        return new TextDecoder().decode(plainBuffer);
    }

    function tamperBase64(b64) {
        const bytes = base64ToBytes(b64);
        if (!bytes.length) return b64;
        bytes[0] = bytes[0] ^ 0xff;
        return bytesToBase64(bytes);
    }

    function classifyDemoPassword(pwd) {
        if (!pwd || pwd.length < 8) return "Weak";
        let classes = 0;
        if (/[A-Z]/.test(pwd)) classes++;
        if (/[a-z]/.test(pwd)) classes++;
        if (/[0-9]/.test(pwd)) classes++;
        if (/[^A-Za-z0-9]/.test(pwd)) classes++;
        if (pwd.length >= 14 && classes >= 3) return "Strong";
        if (pwd.length >= 10 && classes >= 2) return "Moderate";
        return "Weak";
    }

    function createDemoStore(initialEntries) {
        const seed = initialEntries || [
            { id: "demo-1", title: "CloudHost Sandbox", url: "https://cloud.example.test", username: "alex.demo@example.test", password: "V8!xQ#92mL@pR4$z", category: "Work" },
            { id: "demo-2", title: "University Portal", url: "https://campus.example.test", username: "student.demo@example.test", password: "Campus2026!", category: "Education" },
            { id: "demo-3", title: "DevForge Git", url: "https://git.example.test", username: "dev.sandbox@example.test", password: "K9$mP!74wN#2qT8v", category: "Development" },
            { id: "demo-4", title: "Forum Archive", url: "https://forum.example.test", username: "reader.demo@example.test", password: "abc123", category: "Social" }
        ];
        let items = seed.map((item) => ({ ...item }));
        let nextSeq = items.length + 1;

        return {
            list(query = "") {
                const q = query.trim().toLowerCase();
                if (!q) return items.map((i) => ({ ...i }));
                return items
                    .filter((i) =>
                        i.title.toLowerCase().includes(q) ||
                        i.username.toLowerCase().includes(q) ||
                        (i.category || "").toLowerCase().includes(q)
                    )
                    .map((i) => ({ ...i }));
            },
            add(entry) {
                const created = {
                    id: `demo-${nextSeq++}`,
                    title: String(entry.title || "").trim(),
                    url: String(entry.url || "").trim(),
                    username: String(entry.username || "").trim(),
                    password: String(entry.password || ""),
                    category: String(entry.category || "General").trim()
                };
                if (!created.title || !created.password) {
                    throw new Error("Title and demo password are required.");
                }
                items.unshift(created);
                return { ...created };
            },
            update(id, patch) {
                const idx = items.findIndex((i) => i.id === id);
                if (idx === -1) throw new Error("Demo entry not found.");
                items[idx] = {
                    ...items[idx],
                    title: patch.title !== undefined ? String(patch.title).trim() : items[idx].title,
                    url: patch.url !== undefined ? String(patch.url).trim() : items[idx].url,
                    username: patch.username !== undefined ? String(patch.username).trim() : items[idx].username,
                    password: patch.password !== undefined ? String(patch.password) : items[idx].password,
                    category: patch.category !== undefined ? String(patch.category).trim() : items[idx].category
                };
                return { ...items[idx] };
            },
            remove(id) {
                const before = items.length;
                items = items.filter((i) => i.id !== id);
                return items.length < before;
            },
            healthStats() {
                const stats = { Strong: 0, Moderate: 0, Weak: 0 };
                items.forEach((item) => {
                    stats[classifyDemoPassword(item.password)]++;
                });
                return stats;
            }
        };
    }

    if (typeof module !== "undefined" && module.exports) {
        module.exports = {
            generateDemoKey,
            encryptAesGcm,
            decryptAesGcm,
            tamperBase64,
            classifyDemoPassword,
            createDemoStore
        };
    }

    // Browser UI wiring
    if (typeof document !== "undefined") {
        document.addEventListener("DOMContentLoaded", async () => {
            const store = createDemoStore();
            let activeKey = await generateDemoKey();
            let lastEncrypted = null;

            const searchInput = document.getElementById("demoSearchInput");
            const vaultTableBody = document.getElementById("demoVaultBody");
            const healthCanvas = document.getElementById("demoHealthCanvas");
            const healthSummary = document.getElementById("demoHealthSummary");

            const form = document.getElementById("demoEntryForm");
            const editIdInput = document.getElementById("demoEditId");
            const titleInput = document.getElementById("demoTitle");
            const urlInput = document.getElementById("demoUrl");
            const userInput = document.getElementById("demoUsername");
            const passInput = document.getElementById("demoPassword");
            const catInput = document.getElementById("demoCategory");
            const saveBtn = document.getElementById("demoSaveBtn");
            const cancelEditBtn = document.getElementById("demoCancelEditBtn");
            const genPreviewBtn = document.getElementById("demoGenPreviewBtn");
            const genPreviewOut = document.getElementById("demoGenPreviewOut");

            const cryptoPlainInput = document.getElementById("cryptoPlainInput");
            const encryptBtn = document.getElementById("demoEncryptBtn");
            const decryptBtn = document.getElementById("demoDecryptBtn");
            const wrongKeyBtn = document.getElementById("demoWrongKeyBtn");
            const tamperBtn = document.getElementById("demoTamperBtn");
            const rotateKeyBtn = document.getElementById("demoRotateKeyBtn");
            const ivOut = document.getElementById("demoIvOut");
            const cipherOut = document.getElementById("demoCipherOut");
            const decryptOut = document.getElementById("demoDecryptOut");

            if (!vaultTableBody) return;

            function generatePreviewPassword() {
                const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
                const bytes = getRandomBytes(20);
                let out = "";
                for (let i = 0; i < bytes.length; i++) {
                    out += chars[bytes[i] % chars.length];
                }
                return out;
            }

            function drawDonutChart(stats) {
                if (!healthCanvas) return;
                const ctx = healthCanvas.getContext("2d");
                const total = stats.Strong + stats.Moderate + stats.Weak;
                const w = healthCanvas.width;
                const h = healthCanvas.height;
                const cx = w / 2;
                const cy = h / 2;
                const radius = Math.min(w, h) * 0.4;

                ctx.clearRect(0, 0, w, h);

                if (total === 0) {
                    ctx.beginPath();
                    ctx.arc(cx, cy, radius, 0, Math.PI * 2);
                    ctx.strokeStyle = "rgba(255,255,255,0.12)";
                    ctx.lineWidth = 22;
                    ctx.stroke();
                } else {
                    const segments = [
                        { count: stats.Strong, color: "#10b981" },
                        { count: stats.Moderate, color: "#f59e0b" },
                        { count: stats.Weak, color: "#f43f5e" }
                    ];
                    let startAngle = -Math.PI / 2;
                    segments.forEach((seg) => {
                        if (!seg.count) return;
                        const slice = (seg.count / total) * Math.PI * 2;
                        ctx.beginPath();
                        ctx.arc(cx, cy, radius, startAngle, startAngle + slice);
                        ctx.strokeStyle = seg.color;
                        ctx.lineWidth = 22;
                        ctx.stroke();
                        startAngle += slice;
                    });
                }

                ctx.fillStyle = "#f1f5f9";
                ctx.font = "bold 22px Outfit, sans-serif";
                ctx.textAlign = "center";
                ctx.textBaseline = "middle";
                ctx.fillText(`${total}`, cx, cy - 8);
                ctx.fillStyle = "#94a3b8";
                ctx.font = "12px Plus Jakarta Sans, sans-serif";
                ctx.fillText("Entries", cx, cy + 14);

                if (healthSummary) {
                    healthSummary.textContent = `Strong: ${stats.Strong} • Moderate: ${stats.Moderate} • Weak: ${stats.Weak}`;
                }
            }

            function renderVault() {
                const items = store.list(searchInput ? searchInput.value : "");
                vaultTableBody.innerHTML = "";

                if (!items.length) {
                    const tr = document.createElement("tr");
                    const td = document.createElement("td");
                    td.colSpan = 5;
                    td.style.textAlign = "center";
                    td.style.color = "var(--text-muted)";
                    td.style.padding = "20px";
                    td.textContent = "No demo entries match your search.";
                    tr.appendChild(td);
                    vaultTableBody.appendChild(tr);
                } else {
                    items.forEach((item) => {
                        const tr = document.createElement("tr");

                        const tdTitle = document.createElement("td");
                        tdTitle.textContent = item.title;

                        const tdUser = document.createElement("td");
                        tdUser.textContent = item.username || "—";

                        const tdPass = document.createElement("td");
                        const passSpan = document.createElement("span");
                        passSpan.style.fontFamily = "ui-monospace, monospace";
                        passSpan.textContent = "••••••••••••";
                        let revealed = false;

                        const revealBtn = document.createElement("button");
                        revealBtn.type = "button";
                        revealBtn.className = "btn-icon";
                        revealBtn.style.marginLeft = "8px";
                        revealBtn.style.padding = "4px 8px";
                        revealBtn.textContent = "Show";
                        revealBtn.addEventListener("click", () => {
                            revealed = !revealed;
                            passSpan.textContent = revealed ? item.password : "••••••••••••";
                            revealBtn.textContent = revealed ? "Hide" : "Show";
                        });
                        tdPass.appendChild(passSpan);
                        tdPass.appendChild(revealBtn);

                        const tdHealth = document.createElement("td");
                        const rating = classifyDemoPassword(item.password);
                        const badge = document.createElement("span");
                        badge.className = "vault-badge";
                        badge.textContent = rating;
                        if (rating === "Strong") {
                            badge.style.background = "rgba(16, 185, 129, 0.15)";
                            badge.style.color = "#6ee7b7";
                        } else if (rating === "Moderate") {
                            badge.style.background = "rgba(245, 158, 11, 0.15)";
                            badge.style.color = "#fcd34d";
                        } else {
                            badge.style.background = "rgba(244, 63, 94, 0.15)";
                            badge.style.color = "#fda4af";
                        }
                        tdHealth.appendChild(badge);

                        const tdActions = document.createElement("td");
                        tdActions.style.display = "flex";
                        tdActions.style.gap = "6px";

                        const editBtn = document.createElement("button");
                        editBtn.type = "button";
                        editBtn.className = "btn-icon";
                        editBtn.style.padding = "5px 10px";
                        editBtn.textContent = "Edit";
                        editBtn.addEventListener("click", () => {
                            editIdInput.value = item.id;
                            titleInput.value = item.title;
                            urlInput.value = item.url;
                            userInput.value = item.username;
                            passInput.value = item.password;
                            catInput.value = item.category || "Work";
                            saveBtn.textContent = "Update Demo Entry";
                            cancelEditBtn.style.display = "inline-flex";
                        });

                        const delBtn = document.createElement("button");
                        delBtn.type = "button";
                        delBtn.className = "btn-icon";
                        delBtn.style.padding = "5px 10px";
                        delBtn.textContent = "Delete";
                        delBtn.addEventListener("click", () => {
                            store.remove(item.id);
                            renderVault();
                        });

                        tdActions.appendChild(editBtn);
                        tdActions.appendChild(delBtn);

                        tr.appendChild(tdTitle);
                        tr.appendChild(tdUser);
                        tr.appendChild(tdPass);
                        tr.appendChild(tdHealth);
                        tr.appendChild(tdActions);
                        vaultTableBody.appendChild(tr);
                    });
                }

                drawDonutChart(store.healthStats());
            }

            if (searchInput) searchInput.addEventListener("input", renderVault);

            if (form) {
                form.addEventListener("submit", (e) => {
                    e.preventDefault();
                    const payload = {
                        title: titleInput.value,
                        url: urlInput.value,
                        username: userInput.value,
                        password: passInput.value,
                        category: catInput.value
                    };
                    if (editIdInput.value) {
                        store.update(editIdInput.value, payload);
                    } else {
                        store.add(payload);
                    }
                    editIdInput.value = "";
                    form.reset();
                    saveBtn.textContent = "Add Demo Entry";
                    cancelEditBtn.style.display = "none";
                    renderVault();
                });
            }

            if (cancelEditBtn) {
                cancelEditBtn.addEventListener("click", () => {
                    editIdInput.value = "";
                    form.reset();
                    saveBtn.textContent = "Add Demo Entry";
                    cancelEditBtn.style.display = "none";
                });
            }

            if (genPreviewBtn && genPreviewOut) {
                const refreshGen = () => {
                    const pwd = generatePreviewPassword();
                    genPreviewOut.value = pwd;
                };
                genPreviewBtn.addEventListener("click", refreshGen);
                refreshGen();
            }

            async function runEncrypt() {
                const text = cryptoPlainInput.value || "DummyDemoSecret!2026";
                lastEncrypted = await encryptAesGcm(activeKey, text);
                ivOut.textContent = lastEncrypted.ivBase64;
                cipherOut.textContent = lastEncrypted.ciphertextBase64;
                decryptOut.textContent = "Ready to decrypt with authorized in-memory key.";
                decryptOut.style.color = "var(--text-secondary)";
            }

            if (encryptBtn) encryptBtn.addEventListener("click", runEncrypt);

            if (decryptBtn) {
                decryptBtn.addEventListener("click", async () => {
                    if (!lastEncrypted) return;
                    try {
                        const plain = await decryptAesGcm(activeKey, lastEncrypted.ivBase64, lastEncrypted.ciphertextBase64);
                        decryptOut.textContent = `Decrypted: ${plain}`;
                        decryptOut.style.color = "#6ee7b7";
                    } catch {
                        decryptOut.textContent = "Decryption failed: authentication tag or key mismatch.";
                        decryptOut.style.color = "#fda4af";
                    }
                });
            }

            if (wrongKeyBtn) {
                wrongKeyBtn.addEventListener("click", async () => {
                    if (!lastEncrypted) return;
                    const wrongKey = await generateDemoKey();
                    try {
                        await decryptAesGcm(wrongKey, lastEncrypted.ivBase64, lastEncrypted.ciphertextBase64);
                    } catch {
                        decryptOut.textContent = "Rejected as expected: Wrong AES-256-GCM key cannot decrypt or forge tag.";
                        decryptOut.style.color = "#fda4af";
                    }
                });
            }

            if (tamperBtn) {
                tamperBtn.addEventListener("click", async () => {
                    if (!lastEncrypted) return;
                    const tampered = tamperBase64(lastEncrypted.ciphertextBase64);
                    try {
                        await decryptAesGcm(activeKey, lastEncrypted.ivBase64, tampered);
                    } catch {
                        decryptOut.textContent = "Rejected as expected: Tampered ciphertext failed GCM integrity check.";
                        decryptOut.style.color = "#fda4af";
                    }
                });
            }

            if (rotateKeyBtn) {
                rotateKeyBtn.addEventListener("click", async () => {
                    activeKey = await generateDemoKey();
                    await runEncrypt();
                });
            }

            renderVault();
            await runEncrypt();
        });
    }
})(typeof window !== "undefined" ? window : globalThis);
