import crypto from "crypto";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({
      error: "method_not_allowed"
    });
  }

  try {
    // VERIFY ADMIN SESSION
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

    if (
      typeof session.exp !== "number" ||
      session.exp <= Date.now()
    ) {
      return res.status(401).json({
        error: "session_expired"
      });
    }

    // VALIDATE LICENSE ID
    const { id } = req.body || {};

    if (typeof id !== "string" || !id.trim()) {
      return res.status(400).json({
        error: "missing_license_id"
      });
    }

    const supabaseUrl =
      "https://bmnifqwlltgdczeyocpg.supabase.co";

    const headers = {
      "apikey": supabaseKey,
      "Authorization": `Bearer ${supabaseKey}`,
      "Content-Type": "application/json"
    };

    const licenseId = encodeURIComponent(id.trim());

    // CHECK LICENSE AND RESET LEGACY HWID
    const licenseResponse = await fetch(
      `${supabaseUrl}/rest/v1/license_keys?id=eq.${licenseId}`,
      {
        method: "PATCH",
        headers: {
          ...headers,
          "Prefer": "return=representation"
        },
        body: JSON.stringify({
          hwid: null
        })
      }
    );

    if (!licenseResponse.ok) {
      console.error(
        "License reset error:",
        await licenseResponse.text()
      );

      return res.status(500).json({
        error: "database_error"
      });
    }

    const licenseResult = await licenseResponse.json();

    if (!licenseResult.length) {
      return res.status(404).json({
        error: "license_not_found"
      });
    }

    // DELETE ALL REGISTERED DEVICES
    const deviceResponse = await fetch(
      `${supabaseUrl}/rest/v1/license_devices?license_id=eq.${licenseId}`,
      {
        method: "DELETE",
        headers: {
          ...headers,
          "Prefer": "return=minimal"
        }
      }
    );

    if (!deviceResponse.ok) {
      console.error(
        "Device reset error:",
        await deviceResponse.text()
      );

      return res.status(500).json({
        error: "device_reset_failed"
      });
    }

    return res.status(200).json({
      success: true,
      message: "all_devices_reset_success"
    });

  } catch (error) {
    console.error("Reset device error:", error);

    return res.status(500).json({
      error: "internal_server_error"
    });
  }
}
