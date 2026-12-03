
import crypto from "crypto";

export default function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "method_not_allowed"
    });
  }

  const adminPassword = process.env.ADMIN_PASSWORD;
  const sessionSecret = process.env.ADMIN_SESSION_SECRET;

  if (!adminPassword || !sessionSecret) {
    return res.status(500).json({
      error: "server_configuration_error"
    });
  }

  const password = req.body?.password;

  if (
    typeof password !== "string" ||
    password.length !== adminPassword.length ||
    !crypto.timingSafeEqual(
      Buffer.from(password),
      Buffer.from(adminPassword)
    )
  ) {
    return res.status(401).json({
      error: "invalid_password"
    });
  }

  const payload = Buffer.from(
    JSON.stringify({
      exp: Date.now() + 8 * 60 * 60 * 1000
    })
  ).toString("base64url");

  const signature = crypto
    .createHmac("sha256", sessionSecret)
    .update(payload)
    .digest("base64url");

  res.setHeader("Set-Cookie",
    `ryoo_admin=${payload}.${signature}; Path=/api/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=28800`
  );

  return res.status(200).json({
    success: true
  });
}
