export default async function handler(req, res) {
  // CORS configuration
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization"
  );

  // Handle browser/WebView preflight request
  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  // Only allow POST requests
  if (req.method !== "POST") {
    return res.status(405).json({
      valid: false,
      status: "method_not_allowed",
      error: "method_not_allowed",
    });
  }

  try {
    const body =
      typeof req.body === "string"
        ? JSON.parse(req.body)
        : req.body || {};

    // Support legacy and modern parameter names
    const license_key =
      body.license_key || body.key || body.license;

    const hwid = body.hwid || body.device_id;

    // Validate parameters
    if (
      typeof license_key !== "string" ||
      typeof hwid !== "string" ||
      !license_key.trim() ||
      !hwid.trim()
    ) {
      return res.status(400).json({
        valid: false,
        status: "missing_parameters",
        error: "missing_parameters",
        reason: "missing_parameters",
      });
    }

    // Get Supabase anonymous key
    const supabaseKey = process.env.SUPABASE_ANON_KEY;

    if (!supabaseKey) {
      return res.status(500).json({
        valid: false,
        status: "server_error",
        error: "server_error",
      });
    }

    // Forward authentication request to Supabase
    const response = await fetch(
      "https://bmnifqwlltgdczeyocpg.supabase.co/functions/v1/smooth-function",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`,
        },
        body: JSON.stringify({
          license_key: license_key.trim(),
          hwid: hwid.trim(),
        }),
      }
    );

    // Read Supabase response
    const raw = await response.text();

    let data;

    try {
      data = raw ? JSON.parse(raw) : {};
    } catch {
      data = {
        error: "invalid_server_response",
      };
    }

    // Handle authentication errors
    if (!response.ok) {
      const reason =
        data.error || data.reason || "server_error";

      return res.status(response.status).json({
        ...data,
        valid: false,
        status: data.status || reason,
        error: reason,
        reason,
      });
    }

    // Successful authentication
    return res.status(200).json({
      ...data,
      valid: true,
      status: "valid",
      reason: "valid",
    });

  } catch (error) {
    console.error("auth proxy error:", error);

    return res.status(500).json({
      valid: false,
      status: "server_error",
      error: "server_error",
      reason: "server_error",
    });
  }
}
