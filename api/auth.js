export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Vary", "Origin");

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({ error: "method_not_allowed" });
  }

  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : (req.body || {});
    // DeepSeek may send `key`; the Supabase function expects `license_key`.
    const license_key = body.license_key || body.key;
    const hwid = body.hwid;

    if (!license_key || !hwid) {
      return res.status(400).json({ error: "missing_parameters" });
    }

    const supabaseKey = process.env.SUPABASE_ANON_KEY;
    if (!supabaseKey) {
      return res.status(500).json({ error: "server_error" });
    }

    const response = await fetch(
      "https://bmnifqwlltgdczeyocpg.supabase.co/functions/v1/smooth-function",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "apikey": supabaseKey,
          "Authorization": `Bearer ${supabaseKey}`
        },
        body: JSON.stringify({ license_key, hwid })
      }
    );

    const data = await response.json();

    if (!response.ok) {
      // Keep server failures distinct; normalize rejected credentials to invalid_key.
      if (response.status >= 500) {
        return res.status(500).json({ error: "server_error" });
      }
      return res.status(401).json({ error: "invalid_key" });
    }

    return res.status(200).json(data);
  } catch (error) {
    return res.status(500).json({ error: "server_error" });
  }
}
