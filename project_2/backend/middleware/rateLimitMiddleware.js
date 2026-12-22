/**
 * Lightweight in-memory sliding-window rate limiter (IP + optional account key).
 * Prevents brute-force attacks without permanent account lockouts.
 *
 * DEPLOYMENT LIMITATION:
 * Because state is stored in a process-local Map, limits are enforced per Node.js
 * instance. Single-instance deployments (e.g., Render single web service) are fully
 * protected. If scaling horizontally across multiple instances, replace `hits` with
 * a shared Redis store (e.g., `ioredis` + `rate-limit-redis`) so counters are global.
 */
function createRateLimiter({ windowMs = 15 * 60 * 1000, max = 10, keyGenerator, message } = {}) {
    const hits = new Map();

    function cleanup(now) {
        for (const [k, entry] of hits.entries()) {
            if (now > entry.resetAt) {
                hits.delete(k);
            }
        }
    }

    const middleware = (req, res, next) => {
        const now = Date.now();
        if (hits.size > 5000) cleanup(now);

        const ip = req.ip || req.socket?.remoteAddress || "unknown";
        const key = keyGenerator ? keyGenerator(req, ip) : ip;

        let entry = hits.get(key);
        if (!entry || now > entry.resetAt) {
            entry = { count: 0, resetAt: now + windowMs };
            hits.set(key, entry);
        }

        entry.count += 1;

        if (entry.count > max) {
            const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
            res.setHeader("Retry-After", String(retryAfterSec));
            return res.status(429).json({
                message: message || "Too many requests. Please wait before trying again.",
                retryAfterSeconds: retryAfterSec
            });
        }

        next();
    };

    middleware._reset = () => hits.clear();
    return middleware;
}

module.exports = { createRateLimiter };
