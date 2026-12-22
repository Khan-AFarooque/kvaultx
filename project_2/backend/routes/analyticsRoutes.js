const express = require("express");
const crypto = require("node:crypto");
const router = express.Router();
const AnalyticsEvent = require("../models/AnalyticsEvent");
const authMiddleware = require("../middleware/authMiddleware");
const ownerMiddleware = require("../middleware/ownerMiddleware");

const FORBIDDEN_KEYS = new Set([
    "password",
    "masterpassword",
    "token",
    "accesstoken",
    "refreshtoken",
    "secret",
    "key",
    "encryptionkey",
    "vault",
    "credential",
    "credentials",
    "ip",
    "email",
    "cookie"
]);

function sanitizePath(rawPath) {
    if (typeof rawPath !== "string") return "/";
    // Strip query string and URL fragment
    const stripped = rawPath.split("?")[0].split("#")[0].trim();
    if (!stripped.startsWith("/")) return "/";
    return stripped.slice(0, 120) || "/";
}

function hashVisitorId(visitorId) {
    const salt = process.env.ANALYTICS_SALT || process.env.JWT_SECRET || "kvaultx_analytics_default_salt";
    return crypto
        .createHmac("sha256", salt)
        .update(String(visitorId))
        .digest("hex")
        .slice(0, 24);
}

function validateAnalyticsPayload(body) {
    if (!body || typeof body !== "object" || Array.isArray(body)) {
        return { valid: false, error: "Invalid analytics payload." };
    }

    for (const key of Object.keys(body)) {
        if (FORBIDDEN_KEYS.has(key.toLowerCase())) {
            return { valid: false, error: `Forbidden sensitive field: ${key}` };
        }
    }

    const { eventType, path, visitorId } = body;
    if (!AnalyticsEvent.ALLOWED_EVENTS.includes(eventType)) {
        return { valid: false, error: "Unsupported analytics eventType." };
    }

    if (!visitorId || typeof visitorId !== "string" || visitorId.length < 8 || visitorId.length > 128) {
        return { valid: false, error: "Valid anonymous visitorId is required." };
    }

    return {
        valid: true,
        eventType,
        path: sanitizePath(path),
        visitorHash: hashVisitorId(visitorId)
    };
}

// Public privacy-preserving event ingestion
router.post("/event", async (req, res) => {
    const validation = validateAnalyticsPayload(req.body);
    if (!validation.valid) {
        return res.status(400).json({ message: validation.error });
    }

    try {
        const dateKey = new Date().toISOString().slice(0, 10);
        const priorVisit = await AnalyticsEvent.exists({
            visitorHash: validation.visitorHash,
            dateKey: { $ne: dateKey }
        });

        await AnalyticsEvent.create({
            eventType: validation.eventType,
            path: validation.path,
            visitorHash: validation.visitorHash,
            isReturning: Boolean(priorVisit),
            dateKey
        });

        return res.status(201).json({ ok: true });
    } catch (err) {
        console.error("Analytics event error:", err.message);
        return res.status(500).json({ message: "Failed to record analytics event." });
    }
});

// Owner-only aggregated analytics summary
router.get("/summary", authMiddleware, ownerMiddleware, async (req, res) => {
    try {
        const [
            totalPageViews,
            uniqueVisitorList,
            returningVisitorList,
            signupVisits,
            signupConversions,
            topPages,
            toolCounts,
            dailyTrend,
            weeklyTrend
        ] = await Promise.all([
            AnalyticsEvent.countDocuments({ eventType: "page_view" }),
            AnalyticsEvent.distinct("visitorHash"),
            AnalyticsEvent.distinct("visitorHash", { isReturning: true }),
            AnalyticsEvent.countDocuments({ eventType: "signup_visit" }),
            AnalyticsEvent.countDocuments({ eventType: "signup_conversion" }),
            AnalyticsEvent.aggregate([
                { $match: { eventType: "page_view" } },
                { $group: { _id: "$path", count: { $sum: 1 } } },
                { $sort: { count: -1 } },
                { $limit: 10 }
            ]),
            AnalyticsEvent.aggregate([
                { $match: { eventType: { $in: ["tool_generator", "tool_checker", "tool_breach", "demo_interaction"] } } },
                { $group: { _id: "$eventType", count: { $sum: 1 } } },
                { $sort: { count: -1 } }
            ]),
            AnalyticsEvent.aggregate([
                { $group: { _id: "$dateKey", views: { $sum: 1 }, visitors: { $addToSet: "$visitorHash" } } },
                { $project: { date: "$_id", views: 1, uniqueVisitors: { $size: "$visitors" }, _id: 0 } },
                { $sort: { date: -1 } },
                { $limit: 7 }
            ]),
            AnalyticsEvent.aggregate([
                { $group: { _id: { $isoWeek: "$createdAt" }, views: { $sum: 1 }, visitors: { $addToSet: "$visitorHash" } } },
                { $project: { week: "$_id", views: 1, uniqueVisitors: { $size: "$visitors" }, _id: 0 } },
                { $sort: { week: -1 } },
                { $limit: 4 }
            ])
        ]);

        const uniqueVisitors = uniqueVisitorList.length;
        const returningVisitors = returningVisitorList.length;
        const conversionRate = signupVisits > 0 ? Number(((signupConversions / signupVisits) * 100).toFixed(1)) : 0;

        return res.json({
            totalPageViews,
            uniqueVisitors,
            returningVisitors,
            signupVisits,
            signupConversions,
            conversionRate,
            mostVisitedPages: topPages.map((p) => ({ path: p._id, views: p.count })),
            popularTools: toolCounts.map((t) => ({ tool: t._id, uses: t.count })),
            dailyTrend: dailyTrend.reverse(),
            weeklyTrend: weeklyTrend.reverse()
        });
    } catch (err) {
        console.error("Analytics summary error:", err.message);
        return res.status(500).json({ message: "Failed to load analytics summary." });
    }
});

module.exports = router;
module.exports.validateAnalyticsPayload = validateAnalyticsPayload;
module.exports.sanitizePath = sanitizePath;
module.exports.hashVisitorId = hashVisitorId;
