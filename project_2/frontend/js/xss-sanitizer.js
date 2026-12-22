/* =========================================================
   KVaultX XSS Sanitizer & Safe DOM Vault Renderer
   Eliminates innerHTML / inline onclick XSS sinks
   ========================================================= */

(function (root) {
    "use strict";

    function escapeHtml(text) {
        if (text === null || text === undefined) return "";
        return String(text)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    function sanitizeSafeUrl(rawUrl) {
        if (!rawUrl || typeof rawUrl !== "string") return "";
        const trimmed = rawUrl.trim();
        if (!trimmed) return "";

        const candidate = /^https?:\/\//i.test(trimmed)
            ? trimmed
            : (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`);

        try {
            const parsed = new URL(candidate);
            if (parsed.protocol === "http:" || parsed.protocol === "https:") {
                return parsed.href;
            }
            return "";
        } catch {
            return "";
        }
    }

    function buildBadge(isWeak, item, onFix) {
        if (isWeak) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.textContent = "⚠️ Weak — ✨ Fix with AI";
            btn.style.cssText = "background: rgba(239, 68, 68, 0.15); color: #ef4444; border: 1px solid rgba(239, 68, 68, 0.4); padding: 4px 10px; border-radius: 12px; font-size: 11px; font-weight: 700; cursor: pointer; margin-top:0; width:auto;";
            btn.addEventListener("click", () => onFix(item.id, item.title, item.password));
            return btn;
        }
        const span = document.createElement("span");
        span.textContent = "✅ Strong (AES-256)";
        span.style.cssText = "background: rgba(16, 185, 129, 0.15); color: #10b981; border: 1px solid rgba(16, 185, 129, 0.3); padding: 4px 10px; border-radius: 12px; font-size: 11px; font-weight: 700;";
        return span;
    }

    function renderSafeVaultItems(container, items, isTableView, handlers) {
        if (!container) return;
        container.innerHTML = "";

        const {
            getCategoryColor,
            calcPasswordStrength,
            onCopy,
            onToggleFavorite,
            onEdit,
            onDelete,
            onFixAi,
            onToggleReveal
        } = handlers;

        if (isTableView) {
            const wrap = document.createElement("div");
            wrap.style.overflowX = "auto";
            const table = document.createElement("table");
            table.className = "vault-table";
            table.style.cssText = "width: 100%; border-collapse: collapse; text-align: left; font-size: 14px;";

            const thead = document.createElement("thead");
            const headTr = document.createElement("tr");
            headTr.style.cssText = "border-bottom: 1px solid rgba(22, 48, 42, 0.6); color: #a6bba8; font-size: 12px; text-transform: uppercase;";
            ["Title & Category", "Username", "Password", "AI Security Badge", "Actions"].forEach((col, idx) => {
                const th = document.createElement("th");
                th.style.padding = "10px";
                if (idx === 4) th.style.textAlign = "right";
                th.textContent = col;
                headTr.appendChild(th);
            });
            thead.appendChild(headTr);
            table.appendChild(thead);

            const tbody = document.createElement("tbody");
            items.forEach((item) => {
                const tr = document.createElement("tr");
                tr.style.borderBottom = "1px solid rgba(22, 48, 42, 0.3)";

                const tdTitle = document.createElement("td");
                tdTitle.style.cssText = "padding: 12px 10px; font-weight: 600;";
                tdTitle.appendChild(document.createTextNode(item.title || ""));
                const catSpan = document.createElement("span");
                catSpan.style.cssText = `font-size: 10.5px; background: ${getCategoryColor(item.category)}; color: white; padding: 2px 6px; border-radius: 4px; margin-left: 6px;`;
                catSpan.textContent = item.category || "Uncategorized";
                tdTitle.appendChild(catSpan);

                const tdUser = document.createElement("td");
                tdUser.style.cssText = "padding: 12px 10px; color: #a6bba8;";
                tdUser.textContent = item.username || "-";

                const tdPwd = document.createElement("td");
                tdPwd.style.padding = "12px 10px";
                const pwdWrap = document.createElement("div");
                pwdWrap.style.cssText = "display: flex; align-items: center; gap: 6px;";
                const pwdInput = document.createElement("input");
                pwdInput.type = "password";
                pwdInput.className = "card-pwd-field";
                pwdInput.readOnly = true;
                pwdInput.value = item.password || "";
                pwdInput.style.cssText = "margin:0; padding:4px; font-family:monospace; background:transparent; border:none; color:inherit; width:100px; font-size:13px; font-weight:bold;";
                const revBtn = document.createElement("button");
                revBtn.type = "button";
                revBtn.textContent = "Reveal";
                revBtn.style.cssText = "background: rgba(255,255,255,0.1); border:none; color:#a6bba8; padding:3px 6px; font-size:10px; border-radius:4px; margin-top:0; width:auto; cursor:pointer;";
                revBtn.addEventListener("click", () => onToggleReveal(revBtn));
                pwdWrap.appendChild(pwdInput);
                pwdWrap.appendChild(revBtn);
                tdPwd.appendChild(pwdWrap);

                const st = calcPasswordStrength(item.password);
                const tdBadge = document.createElement("td");
                tdBadge.style.padding = "12px 10px";
                tdBadge.appendChild(buildBadge(st.isWeak, item, onFixAi));

                const tdActions = document.createElement("td");
                tdActions.style.cssText = "padding: 12px 10px; text-align: right;";

                const makeBtn = (label, title, bg, handler, extraClass) => {
                    const b = document.createElement("button");
                    b.type = "button";
                    b.textContent = label;
                    b.title = title;
                    if (extraClass) b.className = extraClass;
                    b.style.cssText = `${bg ? `background: ${bg}; ` : ""}padding: 5px 10px; font-size: 11px; margin-top:0; width:auto; cursor:pointer;`;
                    b.addEventListener("click", handler);
                    return b;
                };

                tdActions.appendChild(makeBtn("Copy", "Copy Password", "#2980b9", () => onCopy(item.password)));
                tdActions.appendChild(makeBtn(item.isFavorite ? "★" : "☆", item.isFavorite ? "Bookmarked as Favorite" : "Bookmark as Favorite", "", () => onToggleFavorite(item.id, Boolean(item.isFavorite)), item.isFavorite ? "btn-card-star starred" : "btn-card-star"));
                tdActions.appendChild(makeBtn("Edit", "Edit", "#f39c12", () => onEdit(item.id)));
                tdActions.appendChild(makeBtn("Delete", "Delete", "#c0392b", () => onDelete(item.id)));

                tr.appendChild(tdTitle);
                tr.appendChild(tdUser);
                tr.appendChild(tdPwd);
                tr.appendChild(tdBadge);
                tr.appendChild(tdActions);
                tbody.appendChild(tr);
            });

            table.appendChild(tbody);
            wrap.appendChild(table);
            container.appendChild(wrap);
            return;
        }

        // GRID CARDS VIEW (Safe DOM creation)
        items.forEach((item) => {
            const card = document.createElement("div");
            card.className = "password-card";
            card.dataset.id = item.id || "";

            const header = document.createElement("div");
            header.className = "card-header";
            header.style.cssText = "display: flex; justify-content: space-between; align-items: center;";

            const titleSpan = document.createElement("span");
            titleSpan.className = "card-title";
            titleSpan.style.fontWeight = "700";
            titleSpan.textContent = item.title || "";

            const rightWrap = document.createElement("div");
            rightWrap.style.cssText = "display: flex; align-items: center; gap: 6px;";
            const st = calcPasswordStrength(item.password);
            rightWrap.appendChild(buildBadge(st.isWeak, item, onFixAi));

            const catSpan = document.createElement("span");
            catSpan.className = "card-category";
            catSpan.style.cssText = `background: ${getCategoryColor(item.category)}; color: white; padding: 2px 8px; border-radius: 4px; font-size: 11px;`;
            catSpan.textContent = item.category || "Uncategorized";
            rightWrap.appendChild(catSpan);

            header.appendChild(titleSpan);
            header.appendChild(rightWrap);

            const body = document.createElement("div");
            body.className = "card-body";

            if (item.username) {
                const userP = document.createElement("p");
                userP.appendChild(document.createTextNode("👤 User: "));
                const strong = document.createElement("strong");
                strong.textContent = item.username;
                userP.appendChild(strong);
                body.appendChild(userP);
            }

            const pwdRow = document.createElement("div");
            pwdRow.style.cssText = "display: flex; align-items: center; gap: 10px; margin: 4px 0;";
            const pwdLabel = document.createElement("span");
            pwdLabel.style.fontSize = "13px";
            pwdLabel.textContent = "🔑 Password:";
            const pwdInput = document.createElement("input");
            pwdInput.type = "password";
            pwdInput.className = "card-pwd-field";
            pwdInput.readOnly = true;
            pwdInput.value = item.password || "";
            pwdInput.style.cssText = "margin: 0; padding: 6px; font-family: monospace; font-size: 14px; background: transparent; border: none; color: inherit; width: 150px; font-weight: bold;";
            const revBtn = document.createElement("button");
            revBtn.type = "button";
            revBtn.className = "btn-reveal-pwd";
            revBtn.textContent = "Reveal";
            revBtn.style.cssText = "width: auto; margin-top: 0; padding: 4px 8px; font-size: 11px; background: #555;";
            revBtn.addEventListener("click", () => onToggleReveal(revBtn));
            pwdRow.appendChild(pwdLabel);
            pwdRow.appendChild(pwdInput);
            pwdRow.appendChild(revBtn);
            body.appendChild(pwdRow);

            const safeHref = sanitizeSafeUrl(item.url);
            if (safeHref) {
                const urlP = document.createElement("p");
                urlP.appendChild(document.createTextNode("🌐 URL: "));
                const a = document.createElement("a");
                a.href = safeHref;
                a.target = "_blank";
                a.rel = "noopener noreferrer";
                a.style.cssText = "color: #ffde59; text-decoration: underline;";
                a.textContent = item.url;
                urlP.appendChild(a);
                body.appendChild(urlP);
            }

            if (item.notes) {
                const notesP = document.createElement("p");
                notesP.appendChild(document.createTextNode("📝 Notes: "));
                const nSpan = document.createElement("span");
                nSpan.style.cssText = "font-style: italic; opacity: 0.9;";
                nSpan.textContent = item.notes;
                notesP.appendChild(nSpan);
                body.appendChild(notesP);
            }

            if (item.expiryDate) {
                const expP = document.createElement("p");
                expP.style.color = "#e74c3c";
                expP.textContent = `⏰ Expires: ${new Date(item.expiryDate).toLocaleDateString()}`;
                body.appendChild(expP);
            }

            const actions = document.createElement("div");
            actions.className = "card-actions";
            const addActionBtn = (label, bg, handler, extraClass) => {
                const b = document.createElement("button");
                b.type = "button";
                b.textContent = label;
                if (bg) b.style.background = bg;
                if (extraClass) b.className = extraClass;
                b.addEventListener("click", handler);
                actions.appendChild(b);
            };
            addActionBtn("Copy", "#2980b9", () => onCopy(item.password));
            addActionBtn(item.isFavorite ? "★" : "☆", "", () => onToggleFavorite(item.id, Boolean(item.isFavorite)), item.isFavorite ? "btn-card-star starred" : "btn-card-star");
            addActionBtn("Edit", "#f39c12", () => onEdit(item.id));
            addActionBtn("Delete", "#c0392b", () => onDelete(item.id));
            const fixBtn = document.createElement("button");
            fixBtn.type = "button";
            fixBtn.textContent = "✨ Fix with AI";
            fixBtn.style.cssText = "background: #8e44ad; font-weight: bold;";
            fixBtn.addEventListener("click", () => onFixAi(item.id, item.title, item.password));
            actions.appendChild(fixBtn);

            card.appendChild(header);
            card.appendChild(body);
            card.appendChild(actions);
            container.appendChild(card);
        });
    }

    root.KVaultXSani = {
        escapeHtml,
        sanitizeSafeUrl,
        renderSafeVaultItems
    };

    if (typeof module !== "undefined" && module.exports) {
        module.exports = {
            escapeHtml,
            sanitizeSafeUrl,
            renderSafeVaultItems
        };
    }
})(typeof window !== "undefined" ? window : globalThis);
