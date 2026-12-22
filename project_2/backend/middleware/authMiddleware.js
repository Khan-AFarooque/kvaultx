const jwt = require("jsonwebtoken");
const User = require("../models/user");
const Session = require("../models/Session");

const authMiddleware = async (req, res, next) => {
    try {
        const token = req.cookies?.accessToken || 
                      (req.headers.authorization && req.headers.authorization.startsWith("Bearer ") ? req.headers.authorization.split(" ")[1] : null);

        if (!token) {
            return res.status(401).json({ message: "No token provided, authorization denied" });
        }
        
        try {
            const secret = process.env.JWT_SECRET;
            if (!secret) {
                return res.status(500).json({ message: "Server authentication configuration error" });
            }
            const decoded = jwt.verify(token, secret);

            // Validate session is active and not revoked
            if (decoded.sessionId) {
                const session = await Session.findById(decoded.sessionId).select("isValid user");
                if (!session || !session.isValid || String(session.user) !== String(decoded.id)) {
                    return res.status(401).json({ message: "Session has been revoked or expired", code: "SESSION_REVOKED" });
                }
            }
            
            // Check if the user still exists
            const user = await User.findById(decoded.id).select("-password");
            if (!user) {
                return res.status(401).json({ message: "User not found, authorization denied" });
            }

            if (user.isBlocked) {
                return res.status(403).json({ message: "This account has been blocked due to a reported security incident. Please contact support.", isBlocked: true });
            }

            req.user = user;
            req.sessionId = decoded.sessionId;
            next();
        } catch (err) {
            if (err.name === "TokenExpiredError") {
                return res.status(401).json({ message: "Token expired", code: "TOKEN_EXPIRED" });
            }
            return res.status(401).json({ message: "Token is not valid" });
        }
    } catch (error) {
        console.error("Auth middleware error:", error);
        res.status(500).json({ message: "Server error in authentication middleware" });
    }
};

module.exports = authMiddleware;
