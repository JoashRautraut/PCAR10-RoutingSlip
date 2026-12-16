CREATE TABLE IF NOT EXISTS public.staff_profiles (
  user_id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  email text NOT NULL,
  first_name text NOT NULL DEFAULT 'Staff',
  last_name text NOT NULL DEFAULT '',
  unit_id text,
  requested_unit_id text,
  role text NOT NULL DEFAULT 'staff' CHECK (role IN ('staff', 'admin')),
  is_active boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT staff_profiles_active_has_unit CHECK (NOT is_active OR unit_id IS NOT NULL),
  CONSTRAINT staff_profiles_admin_unit CHECK (role <> 'admin' OR unit_id = 'ADMIN'),
  CONSTRAINT staff_profiles_staff_unit CHECK (role <> 'staff' OR unit_id IS NULL OR unit_id <> 'ADMIN')
);

CREATE OR REPLACE FUNCTION public.is_routing_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.staff_profiles AS profile
    WHERE profile.user_id = (SELECT auth.uid())
      AND profile.role = 'admin'
      AND profile.unit_id = 'ADMIN'
      AND profile.is_active
  );
$$;

CREATE OR REPLACE FUNCTION public.current_staff_unit()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT profile.unit_id
  FROM public.staff_profiles AS profile
  WHERE profile.user_id = (SELECT auth.uid())
    AND profile.role = 'staff'
    AND profile.is_active
  LIMIT 1;
$$;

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

DROP TRIGGER IF EXISTS on_auth_user_created_staff_profile ON auth.users;
CREATE TRIGGER on_auth_user_created_staff_profile
AFTER INSERT ON auth.users
FOR EACH ROW
EXECUTE FUNCTION public.create_staff_profile_from_auth_user();

DROP TRIGGER IF EXISTS on_auth_user_email_updated_staff_profile ON auth.users;
CREATE TRIGGER on_auth_user_email_updated_staff_profile
AFTER UPDATE OF email ON auth.users
FOR EACH ROW
EXECUTE FUNCTION public.create_staff_profile_from_auth_user();

INSERT INTO public.staff_profiles (user_id, email, first_name, last_name)
SELECT
  auth_user.id,
  COALESCE(auth_user.email, ''),
  COALESCE(NULLIF(pg_catalog.btrim(auth_user.raw_user_meta_data ->> 'first_name'), ''), 'Staff'),
  COALESCE(NULLIF(pg_catalog.btrim(auth_user.raw_user_meta_data ->> 'last_name'), ''), '')
FROM auth.users AS auth_user
ON CONFLICT (user_id) DO NOTHING;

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

DROP TRIGGER IF EXISTS protect_staff_profile_fields_before_update ON public.staff_profiles;
CREATE TRIGGER protect_staff_profile_fields_before_update
BEFORE UPDATE ON public.staff_profiles
FOR EACH ROW
EXECUTE FUNCTION public.protect_staff_profile_fields();

REVOKE ALL ON FUNCTION public.is_routing_admin() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.current_staff_unit() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.create_staff_profile_from_auth_user() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.protect_staff_profile_fields() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.is_routing_admin() TO authenticated;
GRANT EXECUTE ON FUNCTION public.current_staff_unit() TO authenticated;

ALTER TABLE public.staff_profiles ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.staff_profiles FROM PUBLIC, anon, authenticated;
GRANT SELECT, UPDATE, DELETE ON TABLE public.staff_profiles TO authenticated;

DO $$
DECLARE
  existing_policy record;
BEGIN
  FOR existing_policy IN
    SELECT policyname
    FROM pg_catalog.pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'staff_profiles'
  LOOP
    EXECUTE pg_catalog.format('DROP POLICY %I ON public.staff_profiles', existing_policy.policyname);
  END LOOP;
END;
$$;

DROP POLICY IF EXISTS staff_profiles_select_self_or_admin ON public.staff_profiles;
CREATE POLICY staff_profiles_select_self_or_admin
ON public.staff_profiles
FOR SELECT
TO authenticated
USING (user_id = (SELECT auth.uid()) OR public.is_routing_admin());

DROP POLICY IF EXISTS staff_profiles_update_self_or_admin ON public.staff_profiles;
CREATE POLICY staff_profiles_update_self_or_admin
ON public.staff_profiles
FOR UPDATE
TO authenticated
USING (user_id = (SELECT auth.uid()) OR public.is_routing_admin())
WITH CHECK (user_id = (SELECT auth.uid()) OR public.is_routing_admin());

DROP POLICY IF EXISTS staff_profiles_delete_admin ON public.staff_profiles;
CREATE POLICY staff_profiles_delete_admin
ON public.staff_profiles
FOR DELETE
TO authenticated
USING (public.is_routing_admin());
