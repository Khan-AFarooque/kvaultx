const mongoose = require("mongoose");

const feedbackSchema = new mongoose.Schema(
    {
        securityFeeling: {
            type: Number,
            min: 1,
            max: 5,
            required: true
        },
        satisfaction: {
            type: Number,
            min: 1,
            max: 5,
            required: true
        },
        easeOfUse: {
            type: Number,
            min: 1,
            max: 5,
            required: true
        },
        requestedFeatures: {
            type: String,
            trim: true,
            maxlength: 500,
            default: ""
        },
        securityConcerns: {
            type: String,
            trim: true,
            maxlength: 500,
            default: ""
        },
        suggestions: {
            type: String,
            trim: true,
            maxlength: 500,
            default: ""
        }
    },
    {
        timestamps: { createdAt: true, updatedAt: false }
    }
);

module.exports = mongoose.model("Feedback", feedbackSchema);
