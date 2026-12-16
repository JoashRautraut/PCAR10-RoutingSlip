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

CREATE OR REPLACE FUNCTION public.sync_staff_login_account_from_profile()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_full_name text;
  v_normalized text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    DELETE FROM public.staff_login_accounts
    WHERE user_id = OLD.user_id;
    RETURN OLD;
  END IF;

  IF COALESCE(NEW.role, 'staff') = 'admin' THEN
    RETURN NEW;
  END IF;

  v_full_name := pg_catalog.btrim(
    pg_catalog.regexp_replace(
      pg_catalog.concat_ws(
        ' ',
        NULLIF(pg_catalog.btrim(COALESCE(NEW.first_name, '')), ''),
        NULLIF(pg_catalog.btrim(COALESCE(NEW.last_name, '')), '')
      ),
      '\s+',
      ' ',
      'g'
    )
  );
  v_normalized := pg_catalog.lower(v_full_name);

  UPDATE public.staff_login_accounts
  SET full_name = CASE WHEN v_full_name <> '' THEN v_full_name ELSE full_name END,
      normalized_name = CASE WHEN v_normalized <> '' THEN v_normalized ELSE normalized_name END,
      unit_id = COALESCE(NULLIF(pg_catalog.btrim(NEW.unit_id), ''), unit_id),
      is_active = COALESCE(NEW.is_active, false),
      updated_at = pg_catalog.now()
  WHERE user_id = NEW.user_id;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.sync_staff_login_account_from_profile() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_sync_staff_login_account_from_profile ON public.staff_profiles;
CREATE TRIGGER trg_sync_staff_login_account_from_profile
AFTER UPDATE OF first_name, last_name, unit_id, is_active OR DELETE
ON public.staff_profiles
FOR EACH ROW
EXECUTE FUNCTION public.sync_staff_login_account_from_profile();
