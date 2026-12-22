/* =========================================================
   KVaultX Privacy-Conscious Analytics Client
   No cookies, no third-party trackers, no PII, no passwords
   ========================================================= */

(function () {
    "use strict";

    function getVisitorId() {
        const key = "kvx_anon_vid";
        try {
            let vid = localStorage.getItem(key);
            if (!vid || vid.length < 8) {
                const bytes = new Uint8Array(16);
                crypto.getRandomValues(bytes);
                vid = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
                localStorage.setItem(key, vid);
            }
            return vid;
        } catch {
            return "ephemeral_anon_visitor";
        }
    }

    function sendEvent(eventType, explicitPath) {
        try {
            const payload = JSON.stringify({
                eventType,
                path: explicitPath || window.location.pathname || "/",
                visitorId: getVisitorId()
            });

            if (navigator.sendBeacon) {
                const blob = new Blob([payload], { type: "application/json" });
                navigator.sendBeacon("/api/analytics/event", blob);
            } else {
                fetch("/api/analytics/event", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: payload,
                    keepalive: true
                }).catch(() => {});
            }
        } catch {
            // Never disrupt user experience if analytics fails
        }
    }

    window.kvaultxTrack = sendEvent;

    document.addEventListener("DOMContentLoaded", () => {
        const path = window.location.pathname || "/";
        sendEvent("page_view", path);

        if (path === "/signup.html" || path === "/pages/signup.html") {
            sendEvent("signup_visit", path);
        } else if (path === "/password-generator") {
            document.getElementById("generateBtn")?.addEventListener("click", () => sendEvent("tool_generator", path));
        } else if (path === "/password-checker") {
            let checkerTracked = false;
            document.getElementById("checkerInput")?.addEventListener("input", () => {
                if (!checkerTracked) {
                    checkerTracked = true;
                    sendEvent("tool_checker", path);
                }
            });
        } else if (path === "/data-breach-checker") {
            document.getElementById("breachForm")?.addEventListener("submit", () => sendEvent("tool_breach", path));
        } else if (path === "/demo") {
            let demoTracked = false;
            document.getElementById("demoEncryptBtn")?.addEventListener("click", () => {
                if (!demoTracked) {
                    demoTracked = true;
                    sendEvent("demo_interaction", path);
                }
            });
        }
    });
})();
