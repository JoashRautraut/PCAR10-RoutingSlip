CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA extensions;

CREATE INDEX IF NOT EXISTS routing_documents_status_updated_at_idx
  ON public.routing_documents (status, updated_at DESC);

CREATE INDEX IF NOT EXISTS routing_documents_ref_no_trgm_idx
  ON public.routing_documents USING gin (ref_no extensions.gin_trgm_ops);

CREATE INDEX IF NOT EXISTS routing_documents_subject_trgm_idx
  ON public.routing_documents USING gin (subject extensions.gin_trgm_ops);

ALTER TABLE public.routing_documents
  ADD COLUMN IF NOT EXISTS involved_units text[] NOT NULL DEFAULT '{}'::text[];

CREATE OR REPLACE FUNCTION public.extract_routing_doc_involved_units(
  p_current_unit text,
  p_history jsonb
)
RETURNS text[]
LANGUAGE sql
IMMUTABLE
SET search_path = ''
AS $$
  SELECT COALESCE(array_agg(DISTINCT unit_val) FILTER (WHERE unit_val IS NOT NULL AND unit_val <> ''), '{}'::text[])
  FROM (
    SELECT btrim(p_current_unit) AS unit_val
    UNION ALL
    SELECT btrim(entry ->> 'fromUnit') AS unit_val
    FROM pg_catalog.jsonb_array_elements(
      CASE
        WHEN pg_catalog.jsonb_typeof(p_history) = 'array' THEN p_history
        ELSE '[]'::jsonb
      END
    ) AS entry
    UNION ALL
    SELECT btrim(entry ->> 'toUnit') AS unit_val
    FROM pg_catalog.jsonb_array_elements(
      CASE
        WHEN pg_catalog.jsonb_typeof(p_history) = 'array' THEN p_history
        ELSE '[]'::jsonb
      END
    ) AS entry
  ) AS extracted;
$$;

CREATE OR REPLACE FUNCTION public.sync_routing_doc_involved_units()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  NEW.involved_units := public.extract_routing_doc_involved_units(NEW.current_unit, NEW.history);
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_sync_routing_doc_involved_units ON public.routing_documents;
CREATE TRIGGER trg_sync_routing_doc_involved_units
  BEFORE INSERT OR UPDATE ON public.routing_documents
  FOR EACH ROW
  EXECUTE FUNCTION public.sync_routing_doc_involved_units();

UPDATE public.routing_documents
SET involved_units = public.extract_routing_doc_involved_units(current_unit, history)
WHERE involved_units IS DISTINCT FROM public.extract_routing_doc_involved_units(current_unit, history);

CREATE INDEX IF NOT EXISTS routing_documents_involved_units_gin_idx
  ON public.routing_documents USING gin (involved_units);

ALTER POLICY routing_documents_select_assigned_unit
ON public.routing_documents
USING (
  public.is_routing_admin()
  OR (
    public.current_staff_unit() IS NOT NULL
    AND (
      current_unit = public.current_staff_unit()
      OR involved_units @> ARRAY[public.current_staff_unit()]
    )
  )
);
