import crypto from "crypto";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "method_not_allowed"
    });
  }

  try {
    const cookie = req.headers.cookie || "";
    const match = cookie.match(/(?:^|;\s*)ryoo_admin=([^;]+)/);

    if (!match) {
      return res.status(401).json({
        error: "unauthorized"
      });
    }

    const sessionSecret = process.env.ADMIN_SESSION_SECRET;
    const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

    if (!sessionSecret || !supabaseKey) {
      return res.status(500).json({
        error: "server_configuration_error"
      });
    }

    const parts = match[1].split(".");

    if (parts.length !== 2) {
      return res.status(401).json({
        error: "invalid_session"
      });
    }

    const [payload, signature] = parts;

    const expected = crypto
      .createHmac("sha256", sessionSecret)
      .update(payload)
      .digest("base64url");

    const receivedBuffer = Buffer.from(signature);
    const expectedBuffer = Buffer.from(expected);

    if (
      receivedBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
    ) {
      return res.status(401).json({
        error: "invalid_session"
      });
    }

    const session = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (!session.exp || session.exp <= Date.now()) {
      return res.status(401).json({
        error: "session_expired"
      });
    }

    const { id, is_active } = req.body || {};

    if (
      typeof id !== "string" ||
      !id.trim() ||
      typeof is_active !== "boolean"
    ) {
      return res.status(400).json({
        error: "invalid_parameters"
      });
    }

    const response = await fetch(
      "https://bmnifqwlltgdczeyocpg.supabase.co/rest/v1/license_keys?id=eq." +
        encodeURIComponent(id.trim()),
      {
        method: "PATCH",
        headers: {
          "apikey": supabaseKey,
          "Content-Type": "application/json",
          "Prefer": "return=representation"
        },
        body: JSON.stringify({
          is_active
        })
      }
    );

    if (!response.ok) {
      console.error("Supabase toggle error:", await response.text());

      return res.status(500).json({
        error: "database_error"
      });
    }

    const result = await response.json();

    if (!result.length) {
      return res.status(404).json({
        error: "license_not_found"
      });
    }

    return res.status(200).json({
      success: true,
      is_active: result[0].is_active
    });

  } catch (error) {
    console.error(error);

    return res.status(500).json({
      error: "internal_server_error"
    });
  }
}
