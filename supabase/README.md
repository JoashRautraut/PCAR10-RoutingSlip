# Supabase Auth and RLS rollout

## Name/unit/password staff login

The staff login flow uses the `staff-auth` Supabase Edge Function:

1. Deploy the function with the service-role key configured in the Supabase project.
2. Run `migrations/20261216103000_name_unit_staff_auth.sql`.
3. Staff registration now submits a name/unit request; it does not require Gmail or a staff-chosen password.
4. In **Manage Staff**, the Admin enters the staff full name, unit, and a four-digit shared unit password, then selects **Approve & Create**.
5. Staff sign in with full name, unit, and the Admin-issued password. A synthetic internal email and Auth password are created server-side; neither is shown to the staff member.
6. Never put `STAFF_AUTH_SEED` or the service-role key in `index.html`. Configure `STAFF_AUTH_SEED` only in Edge Function secrets.

The app uses the email address as the account ID and the selected unit's shared four-digit PIN as the sign-in secret. The browser derives a Supabase-compatible credential from the email and PIN; no separate password is entered. A valid PIN automatically activates the new profile and assigns its unit. Supabase email confirmation must be enabled so users prove they control their email before signing in. Do not put a service-role key in the browser.

## Roll out in this order

1. In Supabase **Authentication → URL Configuration**, set the Site URL to `https://joashrautraut.github.io/PCAR10-RoutingSlip/` and allow that URL plus `http://localhost:4173/**` and `http://127.0.0.1:4173/**` as redirects. In **Authentication → Providers → Email**, enable email sign-in and turn **Confirm email** on. Users must click the confirmation link Supabase sends before they can sign in. For existing accounts, resend confirmation or confirm the account in **Authentication → Users**.
2. Run `migrations/20261215190000_staff_auth_profiles.sql`, `migrations/20261215190500_staff_requested_units.sql`, then `migrations/20261215190600_unit_signup_pins.sql` in the Supabase SQL Editor. These add protected staff profiles, unit assignments, and bcrypt-hashed per-unit PINs. If the first migration was already applied, still run both follow-up migrations.
3. Create a **separate Admin account**; do not promote an AU/staff account. Choose the Admin email, name, and a temporary four-digit Admin PIN. In the SQL Editor, ensure the query mode is **Database** (not **Logs**) before running this PostgreSQL query to generate the Supabase Auth password:

   ```sql
   SELECT encode(
     extensions.digest(
       convert_to(
         'pca-r10-unit-pin-v1:' || lower(btrim('REPLACE_WITH_ADMIN_EMAIL')) || ':' || 'REPLACE_WITH_TEMP_PIN',
         'UTF8'
       ),
       'sha256'
     ),
     'hex'
   ) AS initial_auth_password;
   ```

   Replace both placeholders (use exactly four digits for the PIN), run it, and copy the returned 64-character value. Treat this value like a password: do not share it or include it in screenshots. In **Authentication → Users → Add user**, create the Admin with that email and use the returned value as its password. Use an email you control and complete any required email confirmation. Then run this SQL with the Admin email and the same name/PIN:

   ```sql
   DO $$
   DECLARE
     v_admin_email text := lower(btrim('REPLACE_WITH_ADMIN_EMAIL'));
     v_first_name text := 'REPLACE_WITH_FIRST_NAME';
     v_last_name text := 'REPLACE_WITH_LAST_NAME';
     v_admin_pin text := 'REPLACE_WITH_TEMP_PIN';
     v_user_id uuid;
   BEGIN
     IF v_admin_pin !~ '^[0-9]{4}$' THEN
       RAISE EXCEPTION 'Use exactly four digits for the Admin PIN.';
     END IF;

     SELECT id INTO v_user_id
     FROM auth.users
     WHERE lower(email) = v_admin_email;

     IF v_user_id IS NULL THEN
       RAISE EXCEPTION 'Create the Admin Auth user first.';
     END IF;

     UPDATE public.staff_profiles
     SET email = v_admin_email,
         first_name = v_first_name,
         last_name = v_last_name,
         role = 'admin',
         unit_id = 'ADMIN',
         is_active = true
     WHERE user_id = v_user_id;

     IF NOT FOUND THEN
       RAISE EXCEPTION 'Admin profile was not created by the Auth trigger.';
     END IF;

     INSERT INTO public.staff_unit_signup_codes (unit_id, pin_hash, is_active)
     VALUES ('ADMIN', extensions.crypt(v_admin_pin, extensions.gen_salt('bf', 12)), true)
     ON CONFLICT (unit_id) DO UPDATE
     SET pin_hash = EXCLUDED.pin_hash, is_active = true, updated_at = now();
   END $$;
   ```

   Replace all placeholders; the Admin email and PIN must match the values used to create the Auth user. The Admin can then sign in through the app with that email, name, and PIN. In **Manage Staff**, set the final System Admin PIN and the final PINs for units that do not yet have profiles. An already-configured unit with staff profiles keeps its existing PIN. Staff sign in with their confirmed email, registered name, and unit PIN. The name is checked against the saved name, but without a roster the system cannot verify a self-entered name.
4. After the separate Admin can sign in and unit PINs are configured, run `migrations/20261215191000_routing_documents_rls.sql`. It enables assigned-unit RLS policies and revokes direct anonymous access to `routing_documents`. Then test routing-slip access; until this migration is applied, an RLS-enabled `routing_documents` table with no policies blocks app reads and writes.

The RLS migration replaces existing policies on both tables, so old permissive policies cannot override the new rules. The public QR tracker continues to work through a read-only database function. It returns the reference, status, current unit, and a sanitized route history; it does not return the subject, staff names, recipients, or remarks.

The supported units include `2099` for Other Region / Office. Existing browser-local names and PINs do not become Auth accounts. Accounts created before this PIN flow keep their old Auth password and unit state; recreate/reset them before using the new flow. Four-digit shared PINs are easy to guess and are not an individual identity: anyone who knows another user's email and registered name plus that unit's PIN can impersonate that account. Email confirmation proves control of an email, not that the entered staff name is genuine. Share PINs privately. Changing a unit PIN does not change existing Auth credentials; the app blocks unit PIN changes after accounts are assigned. Do not run SQL that disables RLS or grants table access to `anon`.
