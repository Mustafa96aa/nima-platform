# NIMA — Foundation package

Brand: **NIMA**  
Tagline: **GROW SMARTER.**

This package upgrades the existing Next.js 15 starter into the first technical foundation:
- Supabase browser/server clients using the publishable key.
- Auth middleware for protected application routes.
- Arabic/English-ready app shell and a real Supabase connection-status endpoint.
- Initial multi-tenant database foundation with RLS enabled on every application table.
- No service-role key in browser code.

## Requirements
- Node.js 20.9+ (Node 24 is fine)
- A Supabase project
- npm

## Install
```bash
npm install
cp .env.example .env.local
```

Set the two public Supabase values in `.env.local`:
- `NEXT_PUBLIC_SUPABASE_URL`
- `NEXT_PUBLIC_SUPABASE_ANON_KEY` (legacy anon key) OR `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`

Never put a `service_role` or secret key in a `NEXT_PUBLIC_*` variable.

## Database
Run `supabase/migrations/20261220000100_nima_foundation.sql` in the Supabase SQL editor or through the Supabase migration workflow.

The migration creates the initial tenant, branch, membership, customer, loyalty-program, card, ledger, reward, and audit foundations. It is not the complete approved MVP schema yet; additional feature migrations will follow.

## Run
```bash
npm run dev
```
Open http://localhost:3000.

## Verify
```bash
npm run typecheck
npm run lint
npm run build
```

The `/api/health/supabase` endpoint checks whether Supabase can be reached using the public client configuration. It does not expose credentials.

## Important
- Existing NIMA brand tokens are retained as the baseline.
- This package does not claim Apple Wallet / Google Wallet issuance, geofencing, campaigns, billing, or staff transaction flows are implemented.
- Do not deploy to production until the remaining MVP modules and end-to-end tests are complete.
