import crypto from "crypto";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET") {
    return res.status(405).json({
      error: "method_not_allowed"
    });
  }

  const secret = process.env.ADMIN_SESSION_SECRET;
  const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!secret || !supabaseKey) {
    return res.status(500).json({
      error: "server_configuration_error"
    });
  }

  const cookies = (req.headers.cookie || "")
    .split(";")
    .map(item => item.trim());

  const cookie = cookies.find(item =>
    item.startsWith("ryoo_admin=")
  );

  if (!cookie) {
    return res.status(401).json({
      error: "unauthorized"
    });
  }

  // VERIFY ADMIN SESSION
  try {
    const value = cookie.substring("ryoo_admin=".length);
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

  } catch (error) {
    return res.status(401).json({
      error: "invalid_session"
    });
  }

  const supabaseUrl =
    "https://bmnifqwlltgdczeyocpg.supabase.co";

  const headers = {
    "apikey": supabaseKey,
    "Authorization": `Bearer ${supabaseKey}`
  };

  try {
    // GET LICENSE LIST
    const response = await fetch(
      `${supabaseUrl}/rest/v1/license_keys?select=id,license_key,hwid,expires_at,is_active,created_at,max_devices&order=created_at.desc&limit=100`,
      {
        method: "GET",
        headers
      }
    );

    if (!response.ok) {
      return res.status(502).json({
        error: "database_error"
      });
    }

    const licenses = await response.json();

    // COUNT REGISTERED DEVICES FOR EACH LICENSE
    const licensesWithDevices = await Promise.all(
      licenses.map(async (license) => {
        const countResponse = await fetch(
          `${supabaseUrl}/rest/v1/license_devices?select=id&license_id=eq.${encodeURIComponent(license.id)}`,
          {
            method: "GET",
            headers: {
              ...headers,
              "Prefer": "count=exact",
              "Range-Unit": "items",
              "Range": "0-0"
            }
          }
        );

        if (!countResponse.ok) {
          throw new Error("device_count_error");
        }

        const contentRange =
          countResponse.headers.get("content-range");

        const match = contentRange?.match(/\/(\d+)$/);

        if (!match) {
          throw new Error("invalid_device_count");
        }

        const registeredDevices = Number(match[1]);

        return {
          ...license,
          max_devices: license.max_devices ?? 1,
          registered_devices: registeredDevices
        };
      })
    );

    return res.status(200).json({
      success: true,
      licenses: licensesWithDevices
    });

  } catch (error) {
    return res.status(500).json({
      error: "server_error"
    });
  }
}
