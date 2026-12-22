/**
 * Validates mandatory security secrets at startup without ever printing secret values.
 */
const REQUIRED_SECRET_KEYS = [
    "JWT_SECRET",
    "JWT_REFRESH_SECRET",
    "ENCRYPTION_KEY"
];

function validateRequiredSecrets(env = process.env) {
    const missing = REQUIRED_SECRET_KEYS.filter((key) => {
        const val = env[key];
        return typeof val !== "string" || val.trim().length < 16;
    });

    if (missing.length > 0) {
        throw new Error(
            `FATAL: Missing or too-short mandatory security environment variable(s): ${missing.join(", ")}. Server startup aborted.`
        );
    }

    return {
        ok: true,
        checked: [...REQUIRED_SECRET_KEYS]
    };
}

module.exports = {
    REQUIRED_SECRET_KEYS,
    validateRequiredSecrets
};
