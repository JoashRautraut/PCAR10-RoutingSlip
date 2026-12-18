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
         '2099',
         'BAC X'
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
