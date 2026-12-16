CREATE INDEX IF NOT EXISTS routing_documents_current_unit_updated_at_idx
  ON public.routing_documents (current_unit, updated_at DESC);

CREATE INDEX IF NOT EXISTS routing_documents_updated_at_idx
  ON public.routing_documents (updated_at DESC);
