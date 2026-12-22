const SPAMHAUS_URL = "https://www.spamhaus.org/drop/asndrop.json";
const API_BASE = "https://api.cloudflare.com/client/v4";
const PHASE = "http_request_firewall_custom";
const RULE_DESCRIPTION = "Spamhaus ASN-DROP";
const MAX_EXPRESSION_LENGTH = 4096; // expression limit for custom rules

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Fetch with retry on network errors, 429 and 5xx (exponential backoff)
async function fetchWithRetry(url, options = {}, maxAttempts = 3) {
  let lastError;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetch(url, options);
      if (res.status !== 429 && res.status < 500) return res;
      lastError = new Error(`HTTP ${res.status} ${res.statusText}`);
      await res.body?.cancel();
    } catch (err) {
      lastError = err;
    }
    if (attempt < maxAttempts) await sleep(1000 * 2 ** (attempt - 1));
  }
  throw new Error(`Request to ${url} failed after ${maxAttempts} attempt(s): ${lastError.message}`);
}

// Small wrapper around the Cloudflare zone API
async function cfApi(env, path, method = "GET", body) {
  const res = await fetchWithRetry(
    `${API_BASE}/zones/${env.CF_ZONE_ID}${path}`,
    {
      method,
      headers: {
        "Authorization": `Bearer ${env.CF_API_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
    },
    method === "POST" ? 1 : 3 // do not retry non-idempotent requests
  );

  let data;
  try {
    data = await res.json();
  } catch {
    throw new Error(`Cloudflare API returned a non-JSON response (HTTP ${res.status})`);
  }
  return { status: res.status, data };
}

function assertSuccess(response, step) {
  if (!response.data?.success) {
    throw new Error(
      `Cloudflare API error (${step}, HTTP ${response.status}): ${JSON.stringify(response.data?.errors)}`
    );
  }
}

async function updateSpamhausRule(env) {
  if (!env.CF_ZONE_ID || !env.CF_API_TOKEN) {
    throw new Error("Worker secrets CF_ZONE_ID or CF_API_TOKEN are missing!");
  }

  // 1. Load the Spamhaus ASN-DROP list (newline-delimited JSON)
  const res = await fetchWithRetry(SPAMHAUS_URL, {
    headers: { "User-Agent": "Cloudflare-Worker-ASN-Updater/1.0" },
  });
  if (!res.ok) throw new Error(`Spamhaus HTTP error: ${res.status} ${res.statusText}`);
  const text = await res.text();

  // 2. Extract AS numbers (Spamhaus delivers "asn" as a number)
  const asnSet = new Set();
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const item = JSON.parse(trimmed);
      const asn = Number(String(item.asn).replace(/^AS/i, ""));
      if (Number.isInteger(asn) && asn > 0) asnSet.add(asn);
    } catch {
      // Ignore unparsable lines; the metadata line has no "asn" and is skipped above
    }
  }

  const asns = [...asnSet];
  if (!asns.length) throw new Error("No valid ASNs received from Spamhaus");

  // 3. Build the expression and keep it within the length limit
  const prefix = "(ip.src.asnum in {";
  const suffix = "})";
  const included = [];
  let length = prefix.length + suffix.length;
  for (const asn of asns) {
    const added = String(asn).length + (included.length ? 1 : 0);
    if (length + added > MAX_EXPRESSION_LENGTH) break;
    included.push(asn);
    length += added;
  }
  const expression = `${prefix}${included.join(" ")}${suffix}`;

  const rule = {
    description: RULE_DESCRIPTION,
    expression,
    action: "block",
    enabled: true,
  };
  const summary = `${included.length} of ${asns.length} ASNs in rule (${expression.length} of ${MAX_EXPRESSION_LENGTH} characters used).`;

  // 4. Get the entry point ruleset of the custom firewall phase
  const entrypointPath = `/rulesets/phases/${PHASE}/entrypoint`;
  const entry = await cfApi(env, entrypointPath);

  // 4a. No custom ruleset yet -> create it together with the rule
  if (entry.status === 404) {
    const created = await cfApi(env, entrypointPath, "PUT", { rules: [rule] });
    assertSuccess(created, "create ruleset");
    return `Success! Ruleset and rule created. ${summary}`;
  }
  assertSuccess(entry, "get ruleset");

  // 5. Find the target rule by its exact description
  const ruleset = entry.data.result;
  const existing = ruleset.rules?.find((r) => r.description === RULE_DESCRIPTION);

  // 5a. Rule does not exist yet -> add it to the ruleset
  if (!existing) {
    const created = await cfApi(env, `/rulesets/${ruleset.id}/rules`, "POST", rule);
    assertSuccess(created, "create rule");
    return `Success! Rule created. ${summary}`;
  }

  // 5b. Nothing changed -> skip the update
  if (existing.expression === expression && existing.action === "block" && existing.enabled) {
    return `No changes. ${summary}`;
  }

  // 6. Update the existing rule
  const updated = await cfApi(env, `/rulesets/${ruleset.id}/rules/${existing.id}`, "PATCH", rule);
  assertSuccess(updated, "update rule");
  return `Success! Rule updated. ${summary}`;
}

export default {
  // Cron trigger: errors are thrown so failed runs show up in the cron history
  async scheduled(event, env, ctx) {
    console.log(await updateSpamhausRule(env));
  },

  // Manual trigger via HTTP
  async fetch(request, env) {
    // Optional protection: if the secret TRIGGER_KEY is set, require ?key=<TRIGGER_KEY>
    if (env.TRIGGER_KEY) {
      const key = new URL(request.url).searchParams.get("key");
      if (key !== env.TRIGGER_KEY) {
        return new Response("Forbidden", { status: 403 });
      }
    }

    try {
      const result = await updateSpamhausRule(env);
      return new Response(result, { status: 200 });
    } catch (err) {
      console.error(err.message);
      return new Response(`Error: ${err.message}`, { status: 500 });
    }
  },
};
