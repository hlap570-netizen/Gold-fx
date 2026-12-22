# Gold FX server

The local server uses SQLite unless `GOLD_FX_DATABASE_URL` is set. Production
can use the GoldFX Supabase PostgreSQL database by setting that variable to the
project's connection URI. Keep the URI in the hosting provider's secret
environment settings; do not commit it.

Before starting against Supabase, apply `supabase_migration.sql` to the GoldFX
project. The migration creates the app's tables and denies direct access to
the public `anon` and `authenticated` API roles. The app connects server-side
using the PostgreSQL connection URI.

For Render, set `GOLD_FX_DATABASE_URL` to the Supabase session-pooler URI from
Project Settings → Database → Connect, and require SSL (`sslmode=require`).
The Render configuration requires this variable so a deployment cannot
silently fall back to local SQLite.

Existing SQLite data is not imported. The old database remains unchanged.
