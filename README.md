# spamhaus-asn-drop-updater-for-cloudflare
A small Cloudflare Worker that keeps a WAF custom rule in sync with the Spamhaus ASN-DROP list
## Spamhaus ASN-DROP Updater for Cloudflare WAF

A small Cloudflare Worker that keeps a WAF custom rule in sync with the
[Spamhaus ASN-DROP list](https://www.spamhaus.org/blocklists/do-not-route-or-peer/).
Requests from networks (ASNs) listed by Spamhaus are blocked at the edge.

Spamhaus's "Don't Route Or Peer" (DROP) lists cover the worst of the worst
sources of internet traffic: networks that are hijacked or operated by
spammers and cyber criminals. Spamhaus makes them available free of charge
to anyone who wants to add this layer of protection.

This Worker uses the ASN-DROP list, which names entire autonomous systems
(identified by their AS numbers, or ASNs) rather than individual IP ranges.
Because Cloudflare can match requests by ASN, a single rule blocks all of
these networks, no matter how many IP addresses each one covers.

Works on the **Free plan**: no IP lists or paid features required.

## How it works

1. A cron trigger starts the Worker (default: once a day).
2. The Worker downloads the ASN-DROP list from Spamhaus.
3. It builds the expression `(ip.src.asnum in {…})`.
4. It creates or updates a custom rule named `Spamhaus ASN-DROP` with the action `block`.

The ruleset and the rule are created automatically if they do not exist.
If nothing has changed, no update is sent.

## Requirements

- A Cloudflare account with at least one zone
- An API token with the permission **Zone → Zone WAF → Edit** for that zone. You find the settings here: .../settings/profile/api-tokens
- The Zone ID (see the zone's overview page in the dashboard)
- For manual deployment: [Node.js](https://nodejs.org/) and Wrangler

## Success
You see all your WAF rules here: .../URL.TLD/security/security-rules

## Setup

### Option A: Deploy button

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Escargo1/spamhaus-asn-drop-updater-for-cloudflare)

After deploying, add the secrets listed below under
**Worker → Settings → Variables and Secrets**.

### Option B: Manual deployment

```bash
git clone https://github.com/Escargo1/spamhaus-asn-drop-updater-for-cloudflare.git
cd spamhaus-asn-drop-updater-for-cloudflare
npx wrangler deploy
npx wrangler secret put CF_ZONE_ID
npx wrangler secret put CF_API_TOKEN
npx wrangler secret put TRIGGER_KEY   # optional, but recommended
```

## Configuration

| Secret          | Required | Description                                             |
| --------------- | -------- | ------------------------------------------------------- |
| `CF_ZONE_ID`    | yes      | ID of the zone the rule is created in                   |
| `CF_API_TOKEN`  | yes      | API token with **Zone WAF: Edit**                       |
| `TRIGGER_KEY`   | no       | Protects the HTTP endpoint (see "Manual trigger" below) |

The schedule is set in `wrangler.toml`:

```toml
[triggers]
crons = ["17 3 * * *"]
```

Once a day is enough, it is set to 17 minutes after 3 o'clock (3:17 UTC). Please do not fetch the list more often than
necessary.

## Manual trigger

Open the Worker URL to run an update immediately:

```
https://<your-worker>.workers.dev/?key=<TRIGGER_KEY>
```

The response shows the result, for example:

```
Success! Rule updated. 507 of 507 ASNs in rule (3406 of 4096 characters used).
```

**Important:** Without `TRIGGER_KEY`, anyone who knows the URL can trigger
an update. Set the secret or disable the `workers.dev` route.

## Limitations

- A rule expression may be at most 4096 characters long. If the list
  grows beyond that, the remaining ASNs are left out. The response
  shows how many were included.
- The Free plan allows 5 custom rules. This Worker needs one of them.
- The rule is identified by its description `Spamhaus ASN-DROP`. Do not
  rename it, or a second rule will be created.
- Manual changes to this rule are overwritten on the next run.
- One Worker updates one zone. Deploy it once per zone if needed.

## Disclaimer

This project is not affiliated with Spamhaus or Cloudflare. The ASN-DROP
list is provided by The Spamhaus Project and is subject to their terms
of use. Blocking entire networks can also affect legitimate visitors.
Use at your own risk.

## License

MIT
