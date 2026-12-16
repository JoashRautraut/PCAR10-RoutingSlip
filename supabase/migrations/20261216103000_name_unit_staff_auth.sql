CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS public.staff_login_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  full_name text NOT NULL,
  normalized_name text NOT NULL,
  unit_id text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS staff_login_requests_pending_name_unit_idx
  ON public.staff_login_requests (normalized_name, unit_id)
  WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS public.staff_login_accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid UNIQUE REFERENCES auth.users (id) ON DELETE CASCADE,
  full_name text NOT NULL,
  normalized_name text NOT NULL,
  unit_id text NOT NULL,
  synthetic_email text NOT NULL UNIQUE,
  password_salt text NOT NULL,
  password_hash text NOT NULL,
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS staff_login_accounts_name_unit_idx
  ON public.staff_login_accounts (normalized_name, unit_id);

CREATE UNIQUE INDEX IF NOT EXISTS staff_login_accounts_normalized_name_idx
  ON public.staff_login_accounts (normalized_name);

CREATE OR REPLACE FUNCTION public.staff_verify_unit_pin(p_unit_id text, p_pin text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  stored_pin_hash text;
BEGIN
  IF p_unit_id IS NULL OR p_pin IS NULL OR pg_catalog.btrim(p_pin) !~ '^[0-9]{4}$' THEN
    RETURN false;
  END IF;

  SELECT signup_code.pin_hash
  INTO stored_pin_hash
  FROM public.staff_unit_signup_codes AS signup_code
  WHERE signup_code.unit_id = pg_catalog.btrim(p_unit_id)
    AND signup_code.is_active
  LIMIT 1;

  RETURN stored_pin_hash IS NOT NULL
     AND extensions.crypt(pg_catalog.btrim(p_pin), stored_pin_hash) = stored_pin_hash;
END;
$$;

REVOKE ALL ON FUNCTION public.staff_verify_unit_pin(text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.staff_verify_unit_pin(text, text) TO authenticated;

ALTER TABLE public.staff_login_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.staff_login_accounts ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.staff_login_requests FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.staff_login_accounts FROM PUBLIC, anon, authenticated;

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
  IF COALESCE(NEW.raw_user_meta_data ->> 'staff_login_provisioned', 'false') = 'true'
     AND selected_unit_id IS NOT NULL THEN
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
    ON CONFLICT (user_id) DO UPDATE
    SET email = EXCLUDED.email,
        first_name = EXCLUDED.first_name,
        last_name = EXCLUDED.last_name,
        unit_id = EXCLUDED.unit_id,
        requested_unit_id = EXCLUDED.requested_unit_id,
        is_active = EXCLUDED.is_active;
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

  IF selected_unit_id IS NULL OR submitted_pin IS NULL OR submitted_pin !~ '^[0-9]{4}$' THEN
    RAISE EXCEPTION 'A valid unit signup PIN is required.';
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
    user_id, email, first_name, last_name, unit_id, requested_unit_id, is_active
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
