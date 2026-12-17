# OneTime Pins V1

Admin-only PIN issuance with public one-time redemption, Cloudflare Worker + D1.

## Included
- Admin login using a Cloudflare Worker secret (`ADMIN_PASSWORD`)
- 8-digit PINs generated with Web Crypto
- PIN HMAC digests stored in D1 (raw PIN is shown only at creation)
- Server-side atomic single-use redemption (`UPDATE ... RETURNING`)
- Expiry (1 minute to 7 days), revoke, admin list
- HttpOnly/Secure/SameSite session cookie, login/redeem rate limits, basic security headers

## Deploy
1. Create a Cloudflare D1 database named `onetime-pins`.
2. Run `schema.sql` against that database.
3. Copy the database ID into `wrangler.toml`.
4. Set Worker secrets:
   - `ADMIN_PASSWORD`: a long, unique password (at least 16 characters recommended)
   - `PIN_PEPPER`: a separate random secret (recommended; use a password manager to store it)
5. Connect this repository to Cloudflare Workers Builds, with build command blank and deploy command `npx wrangler deploy` (or deploy using Wrangler locally).
6. Ensure the D1 binding is named `DB` and static assets binding is `ASSETS`, as in `wrangler.toml`.
7. Visit the Worker URL. Admin login is the home page; PIN redemption is on the same page below the admin area.

## Local deploy with Wrangler
```bash
npm install -D wrangler
npx wrangler d1 create onetime-pins
# Update database_id in wrangler.toml
npx wrangler d1 execute onetime-pins --remote --file=./schema.sql
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put PIN_PEPPER
npx wrangler deploy
```

## Notes
- This is a first implementation, not a security audit. Before production use, test deployment and redemption end-to-end, enable Cloudflare account-level protections, and back up the D1 database.
- PINs are 8 decimal digits. Do not use them as sole authentication for high-value accounts; deliver them through a separate trusted channel.
- The UI never displays stored PINs again after generation. The database contains only an HMAC digest.
