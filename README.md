

## Cloud (multi-phone) setup

1. Create a free Supabase project. In its SQL editor run `supabase/schema.sql` once.
2. Put the project URL and the publishable (public) key in `config.js`. Leave `url` empty to run on one phone only.
3. Open the app. The first person to open it creates the owner PIN and gets a recovery code (write it down). Then add staff, partners (view only) and executives under Other > Users and PINs.

All data access goes through PIN-checked server functions. The tables are not readable directly with the public key.
