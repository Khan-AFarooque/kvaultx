const express = require("express");
const router = express.Router();
const Feedback = require("../models/Feedback");
const authMiddleware = require("../middleware/authMiddleware");
const ownerMiddleware = require("../middleware/ownerMiddleware");

function validateFeedbackBody(body) {
    if (!body || typeof body !== "object") {
        return { valid: false, error: "Invalid feedback payload." };
    }
    const sec = Number(body.securityFeeling);
    const sat = Number(body.satisfaction);
    const ease = Number(body.easeOfUse);

    const isRating = (n) => Number.isInteger(n) && n >= 1 && n <= 5;
    if (!isRating(sec) || !isRating(sat) || !isRating(ease)) {
        return { valid: false, error: "Ratings (securityFeeling, satisfaction, easeOfUse) must be integers from 1 to 5." };
    }

    const cleanText = (v) => (typeof v === "string" ? v.trim().slice(0, 500) : "");
    return {
        valid: true,
        data: {
            securityFeeling: sec,
            satisfaction: sat,
            easeOfUse: ease,
            requestedFeatures: cleanText(body.requestedFeatures),
            securityConcerns: cleanText(body.securityConcerns),
            suggestions: cleanText(body.suggestions)
        }
    };
}

// Public optional feedback submission
router.post("/", async (req, res) => {
    const check = validateFeedbackBody(req.body);
    if (!check.valid) {
        return res.status(400).json({ message: check.error });
    }

    try {
        await Feedback.create(check.data);
        return res.status(201).json({ message: "Thank you for your feedback!" });
    } catch (err) {
        console.error("Feedback submit error:", err.message);
        return res.status(500).json({ message: "Failed to save feedback." });
    }
});

// Owner-only feedback review
router.get("/", authMiddleware, ownerMiddleware, async (req, res) => {
    try {
        const items = await Feedback.find().sort({ createdAt: -1 }).limit(50).lean();
        return res.json({ feedback: items });
    } catch (err) {
        console.error("Feedback list error:", err.message);
        return res.status(500).json({ message: "Failed to load feedback." });
    }
});

module.exports = router;
module.exports.validateFeedbackBody = validateFeedbackBody;
