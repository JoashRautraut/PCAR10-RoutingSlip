CREATE OR REPLACE FUNCTION public.next_routing_ref_no(p_year integer DEFAULT NULL)
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_year integer := COALESCE(p_year, EXTRACT(YEAR FROM pg_catalog.now())::integer);
  v_prefix text := 'PCA-R10-' || v_year::text || '-';
  v_max_num integer := 0;
  v_next_num integer;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authentication required.';
  END IF;

  SELECT COALESCE(
    MAX(
      (pg_catalog.substring(document.ref_no, '^PCA-R10-' || v_year::text || '-([0-9]+)$'))::integer
    ),
    0
  )
  INTO v_max_num
  FROM public.routing_documents AS document
  WHERE document.ref_no ~ ('^PCA-R10-' || v_year::text || '-[0-9]+$');

  v_next_num := v_max_num + 1;
  RETURN v_prefix || CASE
    WHEN v_next_num < 1000 THEN pg_catalog.lpad(v_next_num::text, 3, '0')
    ELSE v_next_num::text
  END;
END;
$$;

REVOKE ALL ON FUNCTION public.next_routing_ref_no(integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.next_routing_ref_no(integer) TO authenticated;
