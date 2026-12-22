document.addEventListener("DOMContentLoaded", async () => {
    const errBox = document.getElementById("ownerAuthError");
    const content = document.getElementById("ownerAnalyticsContent");

    function showErr(msg) {
        errBox.textContent = msg;
        errBox.style.display = "block";
        content.style.display = "none";
    }

    function fillList(elId, rows, formatter) {
        const el = document.getElementById(elId);
        if (!el) return;
        el.innerHTML = "";
        if (!rows || !rows.length) {
            const li = document.createElement("li");
            li.textContent = "No data recorded yet.";
            el.appendChild(li);
            return;
        }
        rows.forEach((row) => {
            const li = document.createElement("li");
            li.textContent = formatter(row);
            el.appendChild(li);
        });
    }

    try {
        const res = await apiFetch("/analytics/summary");
        const data = await res.json();

        if (!res.ok) {
            showErr(data.message || "Access denied. Owner authorization required.");
            return;
        }

        content.style.display = "block";
        document.getElementById("metricViews").textContent = String(data.totalPageViews || 0);
        document.getElementById("metricUnique").textContent = String(data.uniqueVisitors || 0);
        document.getElementById("metricReturning").textContent = String(data.returningVisitors || 0);
        document.getElementById("metricSignupVisits").textContent = String(data.signupVisits || 0);
        document.getElementById("metricConversions").textContent = String(data.signupConversions || 0);
        document.getElementById("metricConvRate").textContent = `${data.conversionRate || 0}%`;

        fillList("topPagesList", data.mostVisitedPages, (r) => `${r.path} — ${r.views} views`);
        fillList("popularToolsList", data.popularTools, (r) => `${r.tool} — ${r.uses} uses`);
        fillList("dailyTrendList", data.dailyTrend, (r) => `${r.date}: ${r.views} events (${r.uniqueVisitors} unique)`);
        fillList("weeklyTrendList", data.weeklyTrend, (r) => `Week ${r.week}: ${r.views} events (${r.uniqueVisitors} unique)`);

        const fbRes = await apiFetch("/feedback");
        if (fbRes.ok) {
            const fbData = await fbRes.json();
            const list = document.getElementById("feedbackItemsList");
            list.innerHTML = "";
            if (!fbData.feedback || !fbData.feedback.length) {
                list.textContent = "No feedback submissions yet.";
            } else {
                fbData.feedback.forEach((item) => {
                    const card = document.createElement("div");
                    card.className = "control-group";
                    const header = document.createElement("div");
                    header.style.fontWeight = "600";
                    header.textContent = `Security: ${item.securityFeeling}/5 • Satisfaction: ${item.satisfaction}/5 • Ease: ${item.easeOfUse}/5`;
                    const body = document.createElement("p");
                    body.style.color = "var(--text-secondary)";
                    body.style.fontSize = "0.9rem";
                    body.textContent = [
                        item.requestedFeatures ? `Features: ${item.requestedFeatures}` : "",
                        item.securityConcerns ? `Concerns: ${item.securityConcerns}` : "",
                        item.suggestions ? `Suggestions: ${item.suggestions}` : ""
                    ].filter(Boolean).join(" | ") || "Ratings only (no text).";
                    card.appendChild(header);
                    card.appendChild(body);
                    list.appendChild(card);
                });
            }
        }
    } catch (err) {
        showErr("Unable to load owner analytics.");
    }
});
