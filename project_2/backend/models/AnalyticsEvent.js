const mongoose = require("mongoose");

const ALLOWED_EVENTS = [
    "page_view",
    "tool_generator",
    "tool_checker",
    "tool_breach",
    "demo_interaction",
    "signup_visit",
    "signup_conversion"
];

const analyticsEventSchema = new mongoose.Schema(
    {
        eventType: {
            type: String,
            enum: ALLOWED_EVENTS,
            required: true
        },
        path: {
            type: String,
            required: true,
            maxlength: 120
        },
        visitorHash: {
            type: String,
            required: true,
            index: true
        },
        isReturning: {
            type: Boolean,
            default: false
        },
        dateKey: {
            type: String,
            required: true,
            index: true
        }
    },
    {
        timestamps: { createdAt: true, updatedAt: false }
    }
);

// Automatic 90-day retention limit
analyticsEventSchema.index({ createdAt: 1 }, { expireAfterSeconds: 90 * 24 * 60 * 60 });

const AnalyticsEvent = mongoose.model("AnalyticsEvent", analyticsEventSchema);
AnalyticsEvent.ALLOWED_EVENTS = ALLOWED_EVENTS;

module.exports = AnalyticsEvent;
