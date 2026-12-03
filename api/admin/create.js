import crypto from "crypto";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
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

  // Periksa sesi admin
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

  // Periksa pilihan masa aktif
  const duration = req.body?.duration;
  const allowed = ["1", "3", "7", "30", "permanent"];

  if (!allowed.includes(duration)) {
    return res.status(400).json({
      error: "invalid_duration"
    });
  }

  // Buat license key acak
  const random = crypto.randomBytes(9).toString("hex").toUpperCase();

  const licenseKey = [
    "RYOO",
    random.substring(0, 6),
    random.substring(6, 12),
    random.substring(12, 18)
  ].join("-");

  // Hitung tanggal kedaluwarsa
  let expiresAt = null;

  if (duration !== "permanent") {
    const days = Number(duration);
    expiresAt = new Date(
      Date.now() + days * 24 * 60 * 60 * 1000
    ).toISOString();
  }

  try {
    const response = await fetch(
      "https://bmnifqwlltgdczeyocpg.supabase.co/rest/v1/license_keys",
      {
        method: "POST",
        headers: {
          "apikey": supabaseKey,
          "Content-Type": "application/json",
          "Prefer": "return=representation"
        },
        body: JSON.stringify({
          license_key: licenseKey,
          hwid: null,
          expires_at: expiresAt,
          is_active: true
        })
      }
    );

    if (!response.ok) {
      return res.status(502).json({
        error: "database_error"
      });
    }

    const result = await response.json();

    return res.status(201).json({
      success: true,
      license: result[0]
    });

  } catch (error) {
    return res.status(500).json({
      error: "server_error"
    });
  }
}
