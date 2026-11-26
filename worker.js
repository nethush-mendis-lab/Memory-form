const GOOGLE_CLIENT_ID = "930430383469-ej2th5in6l0b3mcvgmnliiofbcr6e3e5.apps.googleusercontent.com";
const SITE_URL = "https://memory-form.nethush-mendis.workers.dev";

const ALLOWED_EMAILS = [
  "nethush-mendis@scas.nsw.edu.au",
  "drlakshanmendis@gmail.com",
  "drkishanthi.g@gmail.com"
];

const COOKIE_NAME = "sb_session";
const SESSION_SECONDS = 604800; // 7 days

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const signingSecret = env.SESSION_SECRET || `${GOOGLE_CLIENT_ID}:storybook-lock-v1`;

    // 1. Handle /logout route
    if (url.pathname === "/logout") {
      return new Response(null, {
        status: 303,
        headers: {
          "Location": "/",
          "Set-Cookie": `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`
        }
      });
    }

    // 2. Check existing signed session cookie
    const rawCookie = getCookie(request, COOKIE_NAME);
    const verifiedEmail = await verifySignedValue(rawCookie, signingSecret);

    if (verifiedEmail && ALLOWED_EMAILS.includes(verifiedEmail)) {
      if (!env.ASSETS) {
        return new Response("Configuration error: Static ASSETS binding is missing.", {
          status: 500,
          headers: { "Content-Type": "text/plain;charset=UTF-8" }
        });
      }
      return env.ASSETS.fetch(request);
    }

    // 3. Handle Google Sign-In POST callback
    if (request.method === "POST") {
      try {
        const formData = await request.formData();
        const credential = formData.get("credential");
        const csrfCookie = getCookie(request, "g_csrf_token");
        const csrfBody = formData.get("g_csrf_token");

        if (!csrfCookie || !csrfBody || csrfCookie !== csrfBody) {
          return htmlResponse(
            loginPage("Security check failed. Please refresh and try again."),
            403
          );
        }

        if (credential) {
          const verifyRes = await fetch(
            `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`
          );

          if (verifyRes.ok) {
            const tokenInfo = await verifyRes.json();
            const email = (tokenInfo.email || "").toLowerCase().trim();
            const validIssuer =
              tokenInfo.iss === "accounts.google.com" ||
              tokenInfo.iss === "https://accounts.google.com";
            const notExpired = Number(tokenInfo.exp) * 1000 > Date.now();

            const isValid =
              tokenInfo.aud === GOOGLE_CLIENT_ID &&
              String(tokenInfo.email_verified) === "true" &&
              validIssuer &&
              notExpired;

            if (isValid && ALLOWED_EMAILS.includes(email)) {
              const signedCookie = await signValue(email, signingSecret);
              return new Response(null, {
                status: 303,
                headers: {
                  "Location": SITE_URL,
                  "Set-Cookie": `${COOKIE_NAME}=${signedCookie}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_SECONDS}`
                }
              });
            }
          }
        }
      } catch {
        return htmlResponse(
          loginPage("Verification error. Please try signing in again."),
          400
        );
      }

      return htmlResponse(
        loginPage("Access Denied: Your Google account is not on the approved list."),
        403
      );
    }

    // 4. Show Sign in with Google page for unauthenticated visitors
    return htmlResponse(loginPage(""), 401);
  }
};

// --- Helper Functions ---

function getCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return rest.join("=");
  }
  return null;
}

async function signValue(value, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuffer = await crypto.subtle.sign("HMAC", key, enc.encode(value));
  const b64Sig = btoa(String.fromCharCode(...new Uint8Array(sigBuffer)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  const b64Val = btoa(encodeURIComponent(value));
  return `${b64Val}.${b64Sig}`;
}

async function verifySignedValue(token, secret) {
  if (!token || !token.includes(".")) return null;
  const [b64Val, b64Sig] = token.split(".");
  if (!b64Val || !b64Sig) return null;

  try {
    const value = decodeURIComponent(atob(b64Val));
    const expected = await signValue(value, secret);
    if (expected.length !== token.length) return null;

    let mismatch = 0;
    for (let i = 0; i < expected.length; i++) {
      mismatch |= expected.charCodeAt(i) ^ token.charCodeAt(i);
    }
    return mismatch === 0 ? value : null;
  } catch {
    return null;
  }
}

function htmlResponse(html, status) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html;charset=UTF-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin-when-cross-origin"
    }
  });
}

function loginPage(errorMessage) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Story Book — Restricted Access</title>
  <script src="https://accounts.google.com/gsi/client" async defer></script>
  <style>
    :root {
      --bg: #f4f4f5;
      --card: #ffffff;
      --text: #18181b;
      --muted: #52525b;
      --border: #e4e4e7;
      --err-bg: #fef2f2;
      --err-text: #dc2626;
      --err-border: #fecaca;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #09090b;
        --card: #18181b;
        --text: #fafafa;
        --muted: #a1a1aa;
        --border: #27272a;
        --err-bg: #450a0a;
        --err-text: #fca5a5;
        --err-border: #7f1d1d;
      }
    }
    * { box-sizing: border-box; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      display: flex;
      justify-content: center;
      align-items: center;
      min-height: 100vh;
      margin: 0;
      padding: 16px;
      background: var(--bg);
      color: var(--text);
    }
    .box {
      background: var(--card);
      border: 1px solid var(--border);
      padding: 2.25rem 2rem;
      border-radius: 14px;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.08);
      width: 100%;
      max-width: 360px;
      text-align: center;
    }
    .icon {
      width: 44px;
      height: 44px;
      margin: 0 auto 14px;
      border-radius: 12px;
      background: rgba(59, 130, 246, 0.12);
      color: #3b82f6;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    h2 { margin: 0 0 8px; font-size: 1.35rem; font-weight: 600; }
    p { margin: 0; color: var(--muted); font-size: 0.9rem; line-height: 1.45; }
    .btn-wrap {
      display: flex;
      justify-content: center;
      margin-top: 22px;
      min-height: 44px;
    }
    .err {
      margin-top: 16px;
      padding: 10px 12px;
      border-radius: 8px;
      background: var(--err-bg);
      color: var(--err-text);
      border: 1px solid var(--err-border);
      font-size: 0.85rem;
      line-height: 1.4;
    }
  </style>
</head>
<body>
  <div class="box">
    <div class="icon">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
      </svg>
    </div>
    <h2>Story Book</h2>
    <p>Sign in with an authorized Google account to view this album.</p>
    <div class="btn-wrap">
      <div id="g_id_onload"
           data-client_id="${GOOGLE_CLIENT_ID}"
           data-login_uri="${SITE_URL}"
           data-ux_mode="redirect"
           data-auto_prompt="false">
      </div>
      <div class="g_id_signin"
           data-type="standard"
           data-size="large"
           data-theme="outline"
           data-shape="rectangular">
      </div>
    </div>
    ${errorMessage ? `<div class="err">${errorMessage}</div>` : ""}
  </div>
</body>
</html>`;
}
