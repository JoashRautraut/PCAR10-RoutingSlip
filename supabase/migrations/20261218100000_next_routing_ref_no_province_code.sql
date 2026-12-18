DROP FUNCTION IF EXISTS public.next_routing_ref_no(integer);

CREATE OR REPLACE FUNCTION public.next_routing_ref_no(
  p_year integer DEFAULT NULL,
  p_code text DEFAULT NULL
)
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_year integer := COALESCE(p_year, EXTRACT(YEAR FROM pg_catalog.now())::integer);
  v_code text := pg_catalog.left(
    pg_catalog.upper(pg_catalog.regexp_replace(COALESCE(p_code, ''), '[^A-Za-z0-9]', '', 'g')),
    8
  );
  v_prefix text := CASE
    WHEN v_code <> '' THEN 'PCA-R10-' || v_code || '-' || v_year::text || '-'
    ELSE 'PCA-R10-' || v_year::text || '-'
  END;
  v_max_num integer := 0;
  v_next_num integer;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authentication required.';
  END IF;

  SELECT COALESCE(
    MAX(
      (pg_catalog.substring(document.ref_no, '^' || v_prefix || '([0-9]+)$'))::integer
    ),
    0
  )
  INTO v_max_num
  FROM public.routing_documents AS document
  WHERE document.ref_no ~ ('^' || v_prefix || '[0-9]+$');

  v_next_num := v_max_num + 1;
  RETURN v_prefix || CASE
    WHEN v_next_num < 1000 THEN pg_catalog.lpad(v_next_num::text, 3, '0')
    ELSE v_next_num::text
  END;
END;
$$;

REVOKE ALL ON FUNCTION public.next_routing_ref_no(integer, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.next_routing_ref_no(integer, text) TO authenticated;
