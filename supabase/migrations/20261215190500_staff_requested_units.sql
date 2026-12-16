ALTER TABLE public.staff_profiles
  ADD COLUMN IF NOT EXISTS requested_unit_id text;

UPDATE public.staff_profiles AS profile
SET requested_unit_id = NULLIF(pg_catalog.btrim(auth_user.raw_user_meta_data ->> 'requested_unit_id'), '')
FROM auth.users AS auth_user
WHERE auth_user.id = profile.user_id
  AND profile.requested_unit_id IS NULL
  AND NULLIF(pg_catalog.btrim(auth_user.raw_user_meta_data ->> 'requested_unit_id'), '') IS NOT NULL;

CREATE OR REPLACE FUNCTION public.create_staff_profile_from_auth_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  INSERT INTO public.staff_profiles (user_id, email, first_name, last_name, requested_unit_id)
  VALUES (
    NEW.id,
    COALESCE(NEW.email, ''),
    COALESCE(NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'first_name'), ''), 'Staff'),
    COALESCE(NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'last_name'), ''), ''),
    NULLIF(pg_catalog.btrim(NEW.raw_user_meta_data ->> 'requested_unit_id'), '')
  )
  ON CONFLICT (user_id) DO UPDATE SET email = EXCLUDED.email;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.protect_staff_profile_fields()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF OLD.user_id = (SELECT auth.uid()) AND NOT public.is_routing_admin() THEN
    NEW.user_id := OLD.user_id;
    NEW.email := OLD.email;
    NEW.unit_id := OLD.unit_id;
    NEW.requested_unit_id := OLD.requested_unit_id;
    NEW.role := OLD.role;
    NEW.is_active := OLD.is_active;
    NEW.created_at := OLD.created_at;
  END IF;
  NEW.updated_at := pg_catalog.now();
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.create_staff_profile_from_auth_user() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_staff_profile_fields() FROM PUBLIC, anon, authenticated;
