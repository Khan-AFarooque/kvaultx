/**
 * Server-side Owner Authorization Middleware.
 * Must run AFTER authMiddleware so req.user is already verified.
 */
const ownerMiddleware = (req, res, next) => {
    const configuredOwner = (process.env.OWNER_EMAIL || "").trim().toLowerCase();
    if (!configuredOwner) {
        return res.status(403).json({
            message: "Owner analytics access is disabled until OWNER_EMAIL is configured on the server."
        });
    }

    const userEmail = (req.user?.email || "").trim().toLowerCase();
    if (!userEmail || userEmail !== configuredOwner) {
        return res.status(403).json({
            message: "Forbidden: Owner authorization required."
        });
    }

    next();
};

module.exports = ownerMiddleware;
