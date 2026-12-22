const dotenv = require("dotenv");
dotenv.config();

const dns = require("dns");
if (dns && dns.setDefaultResultOrder) {
    dns.setDefaultResultOrder("ipv4first");
}

const { validateRequiredSecrets } = require("./config/validateSecrets");
validateRequiredSecrets();

const connectDB = require("./config/db");
const app = require("./app");

connectDB();

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
    console.log(`🚀 Server running on port ${PORT}`);
});