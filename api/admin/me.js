import crypto from "crypto";

export default function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET") {
    return res.status(405).json({
      error: "method_not_allowed"
    });
  }

  const secret = process.env.ADMIN_SESSION_SECRET;

  if (!secret) {
    return res.status(500).json({
      error: "server_configuration_error"
    });
  }

  const cookies = (req.headers.cookie || "")
    .split(";")
    .map(item => item.trim());

  const sessionCookie = cookies.find(item =>
    item.startsWith("ryoo_admin=")
  );

  if (!sessionCookie) {
    return res.status(401).json({
      error: "unauthorized"
    });
  }

  try {
    const value = sessionCookie.substring("ryoo_admin=".length);
    const parts = value.split(".");

    if (parts.length !== 2) {
      throw new Error("invalid_session");
    }

    const [payload, signature] = parts;

    const expected = crypto
      .createHmac("sha256", secret)
      .update(payload)
      .digest();

    const received = Buffer.from(signature, "base64url");

    if (
      received.length !== expected.length ||
      !crypto.timingSafeEqual(received, expected)
    ) {
      throw new Error("invalid_signature");
    }

    const session = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    );

    if (
      typeof session.exp !== "number" ||
      session.exp <= Date.now()
    ) {
      throw new Error("expired_session");
    }

    return res.status(200).json({
      authenticated: true
    });

  } catch (error) {
    return res.status(401).json({
      error: "invalid_session"
    });
  }
}
