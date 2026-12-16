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
    AND (
      current_unit = public.current_staff_unit()
      OR (
        pg_catalog.jsonb_typeof(history) = 'array'
        AND EXISTS (
          SELECT 1
          FROM pg_catalog.jsonb_array_elements(history) AS event(entry)
          WHERE event.entry ->> 'fromUnit' = public.current_staff_unit()
            AND event.entry ->> 'toUnit' = current_unit
        )
      )
    )
  )
);
