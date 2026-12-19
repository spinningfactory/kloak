/**
 * Demo JavaScript Application for Kloak - Host Restriction Demo
 *
 * This app demonstrates the host restriction feature by using TWO secrets:
 * 1. secret-allowed: Configured with getkloak.io/hosts=httpbin.org (will be replaced)
 * 2. secret-blocked: Configured with getkloak.io/hosts=example.com (will NOT be replaced)
 *
 * When making requests to httpbin.org:
 * - X-Secret-Allowed header will show the ORIGINAL value (replaced by Kloak)
 * - X-Secret-Blocked header will show the UUID (NOT replaced, wrong host)
 */

const fs = require("fs");
const https = require("https");

function loadSecret(envVar, defaultValue) {
  const filePath = process.env[envVar];
  if (filePath) {
    try {
      const value = fs.readFileSync(filePath, "utf8").trim();
      console.log(`Loaded secret from ${filePath}`);
      return value;
    } catch (_) {
      // fall through to default
    }
  }
  return defaultValue;
}

// BODY_BYTES (test-only): POST a body of that many bytes with each request,
// so the request's write holds the headers' placeholders and more than one
// TLS record's worth of body.
const bodyBytes = parseInt(process.env.BODY_BYTES || "0", 10);
const body = bodyBytes > 0 ? "b".repeat(bodyBytes) : null;
// BODY_SECRET (test-only): POST the allowed secret as the body instead of
// in headers, written 16 KiB at a time with no Content-Length (chunked):
// a long secret is cut by the chunk-size lines.
const bodySecret = process.env.BODY_SECRET === "true";

function makeRequest(url, headers, secretBody) {
  return new Promise((resolve, reject) => {
    const opts = new URL(url);
    if (body && !secretBody) {
      headers = { ...headers, "Content-Length": String(body.length) };
    }
    const reqOpts = {
      hostname: opts.hostname,
      port: opts.port || 443,
      path: opts.pathname + opts.search,
      method: body || secretBody ? "POST" : "GET",
      headers,
      // Fresh TLS connection per request (no socket pooling). If the uprobe
      // attaches after a reused connection's cipher init, every later request
      // on that socket misses the rewrite permanently — a primary e2e flake.
      // A new connection each time lets a late attach be picked up next request.
      agent: false,
      // Opt-in, test-only (as demo-go's): the e2e suite points the demo at
      // an in-cluster echo with a self-signed certificate.
      rejectUnauthorized: process.env.INSECURE_SKIP_VERIFY !== "true",
    };

    const req = https.request(reqOpts, (res) => {
      let body = "";
      res.on("data", (chunk) => (body += chunk));
      res.on("end", () => resolve({ status: res.statusCode, body }));
    });
    req.on("error", reject);
    req.setTimeout(10000, () => {
      req.destroy(new Error("request timeout"));
    });
    if (secretBody) {
      for (let i = 0; i < secretBody.length; i += 16384) {
        req.write(secretBody.substring(i, i + 16384));
      }
      req.end();
      return;
    }
    req.end(body || undefined);
  });
}

async function main() {
  const keyAllowed = loadSecret("SECRET_ALLOWED_FILE", "allowed-default-key");
  const keyBlocked = loadSecret("SECRET_BLOCKED_FILE", "blocked-default-key");
  const targetURL =
    process.env.TARGET_URL || "https://httpbin.org/headers";
  const interval = parseInt(process.env.REQUEST_INTERVAL || "10", 10) * 1000;

  console.log("=".repeat(60));
  console.log("Kloak Demo (JS): Host Restriction Feature");
  console.log("=".repeat(60));
  console.log(`Target URL: ${targetURL}\n`);
  console.log(
    "Secrets (as seen by the app - these are UUIDs if Kloak is working):"
  );
  console.log(
    `  Secret Allowed (httpbin.org): ${keyAllowed.substring(0, 30)}...`
  );
  console.log(
    `  Secret Blocked (example.com): ${keyBlocked.substring(0, 30)}...`
  );
  console.log("\nExpected behavior:");
  console.log("  - X-Secret-Allowed: Should show ORIGINAL value in response");
  console.log(
    "  - X-Secret-Blocked: Should show UUID in response (not replaced)"
  );
  console.log("=".repeat(60));

  let requestCount = 0;
  while (true) {
    requestCount++;
    console.log(`\n--- Request #${requestCount} ---`);

    try {
      const headers = {
        ...(bodySecret
          ? {}
          : { "X-Secret-Allowed": keyAllowed, Authorization: `Bearer ${keyAllowed}` }),
        "X-Secret-Blocked": keyBlocked,
        // Padding headers to match Python requests library size (~280 bytes total).
        "User-Agent": "node-demo/1.0.0",
        "Accept-Encoding": "gzip, deflate",
        Accept: "*/*",
        Connection: "close",
      };

      const { status, body } = await makeRequest(
        targetURL,
        headers,
        bodySecret ? keyAllowed : null
      );
      console.log(`Status: ${status}`);
      console.log("Response headers echoed back by httpbin:");
      console.log(body.substring(0, 800));
    } catch (err) {
      console.log(`Error: ${err.message}`);
    }

    console.log(
      `\nWaiting ${interval / 1000}s before next request...`
    );
    await new Promise((r) => setTimeout(r, interval));
  }
}

// node runs as the container's PID 1, and the kernel gives PID 1 no default
// action for a signal it has no handler for: without these, SIGTERM is
// ignored and deleting the pod waits out its grace period (30 s by default)
// until the SIGKILL.
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => process.exit(0));
}

main();
