CREATE INDEX IF NOT EXISTS routing_documents_ref_no_lower_idx
  ON public.routing_documents (pg_catalog.lower(ref_no));

CREATE OR REPLACE FUNCTION public.public_track_routing_document(p_ref_no text)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT pg_catalog.jsonb_build_object(
    'id', document.id,
    'ref_no', document.ref_no,
    'subject', 'Private document details are visible only to assigned staff.',
    'status', document.status,
    'current_unit', document.current_unit,
    'created_at', document.created_at,
    'updated_at', document.updated_at,
    'history', COALESCE(
      (
        SELECT pg_catalog.jsonb_agg(
          pg_catalog.jsonb_build_object(
            'timestamp', event.entry ->> 'timestamp',
            'fromUnit', event.entry ->> 'fromUnit',
            'toUnit', event.entry ->> 'toUnit',
            'actionNo', event.entry -> 'actionNo',
            'priority', event.entry ->> 'priority',
            'isReturn', COALESCE(event.entry -> 'isReturn', 'false'::jsonb)
          )
          ORDER BY event.ordinality
        )
        FROM pg_catalog.jsonb_array_elements(document.history)
          WITH ORDINALITY AS event(entry, ordinality)
      ),
      '[]'::jsonb
    )
  )
  FROM public.routing_documents AS document
  WHERE pg_catalog.lower(document.ref_no) = pg_catalog.lower(pg_catalog.btrim(p_ref_no))
  ORDER BY document.updated_at DESC
  LIMIT 1;
$$;

REVOKE ALL ON FUNCTION public.public_track_routing_document(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.public_track_routing_document(text) TO anon, authenticated;

ALTER TABLE public.routing_documents ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.routing_documents FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.routing_documents TO authenticated;

DO $$
DECLARE
  existing_policy record;
BEGIN
  FOR existing_policy IN
    SELECT policyname
    FROM pg_catalog.pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'routing_documents'
  LOOP
    EXECUTE pg_catalog.format('DROP POLICY %I ON public.routing_documents', existing_policy.policyname);
  END LOOP;
END;
$$;

DROP POLICY IF EXISTS routing_documents_select_assigned_unit ON public.routing_documents;
CREATE POLICY routing_documents_select_assigned_unit
ON public.routing_documents
FOR SELECT
TO authenticated
USING (
  public.is_routing_admin()
  OR (
    public.current_staff_unit() IS NOT NULL
    AND current_unit = public.current_staff_unit()
  )
);

DROP POLICY IF EXISTS routing_documents_insert_from_assigned_unit ON public.routing_documents;
CREATE POLICY routing_documents_insert_from_assigned_unit
ON public.routing_documents
FOR INSERT
TO authenticated
WITH CHECK (
  public.is_routing_admin()
  OR (
    public.current_staff_unit() IS NOT NULL
    AND current_unit <> 'ADMIN'
    AND pg_catalog.btrim(current_unit) <> ''
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.jsonb_array_elements(history) AS event(entry)
      WHERE event.entry ->> 'fromUnit' = public.current_staff_unit()
        AND event.entry ->> 'toUnit' = current_unit
    )
  )
);

DROP POLICY IF EXISTS routing_documents_update_from_assigned_unit ON public.routing_documents;
CREATE POLICY routing_documents_update_from_assigned_unit
ON public.routing_documents
FOR UPDATE
TO authenticated
USING (
  public.is_routing_admin()
  OR (
    public.current_staff_unit() IS NOT NULL
    AND current_unit = public.current_staff_unit()
  )
)
WITH CHECK (
  public.is_routing_admin()
  OR (
    public.current_staff_unit() IS NOT NULL
    AND current_unit <> 'ADMIN'
    AND pg_catalog.btrim(current_unit) <> ''
    AND EXISTS (
      SELECT 1
      FROM pg_catalog.jsonb_array_elements(history) AS event(entry)
      WHERE event.entry ->> 'fromUnit' = public.current_staff_unit()
        AND event.entry ->> 'toUnit' = current_unit
    )
  )
);

DROP POLICY IF EXISTS routing_documents_delete_admin ON public.routing_documents;
CREATE POLICY routing_documents_delete_admin
ON public.routing_documents
FOR DELETE
TO authenticated
USING (public.is_routing_admin());
