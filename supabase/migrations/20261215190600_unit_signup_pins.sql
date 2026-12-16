CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

CREATE TABLE IF NOT EXISTS public.staff_unit_signup_codes (
  unit_id text PRIMARY KEY,
  pin_hash text NOT NULL,
  is_active boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.staff_unit_signup_codes ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.staff_unit_signup_codes FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.admin_set_staff_unit_signup_pin(p_unit_id text, p_pin text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.is_routing_admin() THEN
    RAISE EXCEPTION 'Only an active Admin can change unit signup PINs.';
  END IF;

  IF p_unit_id IS NULL
     OR NOT (
       p_unit_id = ANY (ARRAY[
         'ADMIN',
         'ORM',
         'TU',
         'AU',
         'FU',
         'Disbursing',
         'CPRO',
         'Bukidnon Satellite Office',
         'Camiguin Satellite Office',
         'Lanao del Norte',
         'Misamis Oriental',
         'Misamis Occidental',
         '2099'
       ])
     ) THEN
    RAISE EXCEPTION 'Choose a valid PCA Region X unit or provincial office.';
  END IF;

  IF p_pin IS NULL OR pg_catalog.btrim(p_pin) !~ '^[0-9]{4}$' THEN
    RAISE EXCEPTION 'Unit PIN must be exactly 4 digits.';
  END IF;

  IF p_unit_id <> 'ADMIN'
     AND EXISTS (
       SELECT 1
       FROM public.staff_profiles AS profile
       WHERE profile.unit_id = p_unit_id
     ) THEN
    RAISE EXCEPTION 'This unit already has accounts. Reset those accounts before changing their shared PIN.';
  END IF;

  INSERT INTO public.staff_unit_signup_codes (unit_id, pin_hash, is_active, updated_at)
  VALUES (
    p_unit_id,
    extensions.crypt(pg_catalog.btrim(p_pin), extensions.gen_salt('bf', 12)),
    true,
    pg_catalog.now()
  )
  ON CONFLICT (unit_id) DO UPDATE
  SET pin_hash = EXCLUDED.pin_hash,
      is_active = true,
      updated_at = EXCLUDED.updated_at;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_set_staff_unit_signup_pin(text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.admin_set_staff_unit_signup_pin(text, text) TO authenticated;

CREATE OR REPLACE FUNCTION public.create_staff_profile_from_auth_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  selected_unit_id text;
  submitted_pin text;
  stored_pin_hash text;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    UPDATE public.staff_profiles
    SET email = COALESCE(NEW.email, '')
    WHERE user_id = NEW.id;
    RETURN NEW;
  END IF;

  selected_unit_id := NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'requested_unit_id'), '');
  submitted_pin := NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'registration_pin'), '');

  IF selected_unit_id IS NULL AND submitted_pin IS NULL THEN
    INSERT INTO public.staff_profiles (user_id, email, first_name, last_name)
    VALUES (
      NEW.id,
      COALESCE(NEW.email, ''),
      COALESCE(NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'first_name'), ''), 'Staff'),
      COALESCE(NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'last_name'), ''), '')
    )
    ON CONFLICT (user_id) DO UPDATE SET email = EXCLUDED.email;
    RETURN NEW;
  END IF;

  IF selected_unit_id IS NULL OR submitted_pin IS NULL THEN
    RAISE EXCEPTION 'A valid unit signup PIN is required.';
  END IF;
  IF submitted_pin !~ '^[0-9]{4}$' THEN
    RAISE EXCEPTION 'Invalid unit PIN or unit.';
  END IF;

  SELECT signup_code.pin_hash
  INTO stored_pin_hash
  FROM public.staff_unit_signup_codes AS signup_code
  WHERE signup_code.unit_id = selected_unit_id
    AND signup_code.is_active;

  IF stored_pin_hash IS NULL
     OR extensions.crypt(submitted_pin, stored_pin_hash) IS DISTINCT FROM stored_pin_hash THEN
    RAISE EXCEPTION 'Invalid unit signup PIN or unit.';
  END IF;

  UPDATE auth.users
  SET raw_user_meta_data = COALESCE(raw_user_meta_data, '{}'::jsonb) - 'registration_pin'
  WHERE id = NEW.id;

  INSERT INTO public.staff_profiles (
    user_id,
    email,
    first_name,
    last_name,
    unit_id,
    requested_unit_id,
    is_active
  )
  VALUES (
    NEW.id,
    COALESCE(NEW.email, ''),
    COALESCE(NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'first_name'), ''), 'Staff'),
    COALESCE(NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'last_name'), ''), ''),
    selected_unit_id,
    selected_unit_id,
    true
  )
  ON CONFLICT (user_id) DO UPDATE SET email = EXCLUDED.email;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.create_staff_profile_from_auth_user() FROM PUBLIC, anon, authenticated;
