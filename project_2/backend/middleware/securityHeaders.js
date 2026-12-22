/**
 * P1 Security Headers, CSP, Clickjacking, Referrer-Policy & HTTPS Enforcement.
 * Zero external dependencies; preserves existing frontend functionality.
 */
function securityHeadersMiddleware(req, res, next) {
    const isProd = process.env.NODE_ENV === "production";

    // Enforce HTTPS in production behind reverse proxy (Render)
    if (isProd && req.headers["x-forwarded-proto"] === "http") {
        return res.redirect(301, `https://${req.headers.host}${req.originalUrl}`);
    }

    // Prevent MIME-type sniffing
    res.setHeader("X-Content-Type-Options", "nosniff");

    // Clickjacking protection
    res.setHeader("X-Frame-Options", "DENY");

    // Strict referrer policy (never leak paths or fragments externally)
    res.setHeader("Referrer-Policy", "no-referrer");

    // Restrict powerful browser features
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

    // Disable legacy XSS auditor in favor of CSP
    res.setHeader("X-XSS-Protection", "0");

    // HSTS on HTTPS or production
    if (isProd || req.secure || req.headers["x-forwarded-proto"] === "https") {
        res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    }

    // Content Security Policy
    const cspDirectives = [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline'",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com data:",
        "img-src 'self' data: https:",
        "connect-src 'self' https://api.pwnedpasswords.com",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'"
    ];
    res.setHeader("Content-Security-Policy", cspDirectives.join("; "));

    next();
}

function buildCorsOptions() {
    const isProd = process.env.NODE_ENV === "production";
    const envOrigins = (process.env.ALLOWED_ORIGINS || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

    const allowlist = new Set([
        "https://kvaultx.onrender.com",
        ...envOrigins,
        ...(isProd
            ? []
            : [
                  "http://localhost:5000",
                  "http://127.0.0.1:5000",
                  "http://localhost:3000",
                  "http://127.0.0.1:3000"
              ])
    ]);

    return {
        origin(origin, callback) {
            // Allow same-origin / non-browser requests with no Origin header
            if (!origin) return callback(null, true);
            if (allowlist.has(origin)) return callback(null, true);
            return callback(new Error("CORS origin not allowed"));
        },
        credentials: true
    };
}

module.exports = {
    securityHeadersMiddleware,
    buildCorsOptions
};
