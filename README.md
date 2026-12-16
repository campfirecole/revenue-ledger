# Revenue Ledger (Campfire app)

Hosted edition of the Revenue Ledger, embedded in Campfire's left navigation
(3rd Party Apps -> Revenue Ledger). Each person clicks **Connect to Campfire**
once and works in their own workspace.

- Hours tab: push to a revenue contract (usage), to a Project Accounting project
  (time entries), or both. Usage, milestones, subscriptions, invoices and credit
  memos work as before.
- `server.py` serves `ledger.html` and proxies API calls to Campfire with the
  signed-in person's OAuth token. Tokens are sealed into an encrypted session kept
  in that person's browser; the server stores no tokens.

## Render settings

| Setting | Value |
| --- | --- |
| Runtime | Python |
| Build command | `pip install -r requirements.txt` |
| Start command | `python server.py` |
| Health check | `/healthz` |

Environment variables: `CAMPFIRE_CLIENT_ID`, `CAMPFIRE_CLIENT_SECRET`,
`LEDGER_SECRET_KEY` (a Fernet key), `PUBLIC_URL` (this service's https URL).
Changing `LEDGER_SECRET_KEY` signs everyone out.

## Campfire app registration

Settings -> Apps -> Revenue Ledger:
- Redirect URI: `<PUBLIC_URL>/oauth/callback`
- Allowed domain: the service's host
- Navigation: a "Revenue Ledger" group with one page per tab
  (`<PUBLIC_URL>/?tab=hours&dest=project` for Project Time)
