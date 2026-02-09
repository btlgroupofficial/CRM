-- Notes: support pin + edit timestamps
ALTER TABLE public.client_notes
ADD COLUMN IF NOT EXISTS pinned boolean NOT NULL DEFAULT false,
ADD COLUMN IF NOT EXISTS updated_at timestamp with time zone NOT NULL DEFAULT now();

-- Ensure updated_at updates on edit
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_trigger
    WHERE tgname = 'update_client_notes_updated_at'
  ) THEN
    CREATE TRIGGER update_client_notes_updated_at
    BEFORE UPDATE ON public.client_notes
    FOR EACH ROW
    EXECUTE FUNCTION public.update_updated_at_column();
  END IF;
END$$;

-- Allow authors (and admins) to update their own notes (for edit/pin)
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'client_notes'
      AND policyname = 'client_notes_update_access'
  ) THEN
    CREATE POLICY client_notes_update_access
    ON public.client_notes
    FOR UPDATE
    USING (
      public.can_access_client(client_id, auth.uid())
      AND (author_id = auth.uid() OR public.is_admin(auth.uid()))
    )
    WITH CHECK (
      public.can_access_client(client_id, auth.uid())
      AND (author_id = auth.uid() OR public.is_admin(auth.uid()))
    );
  END IF;
END$$;

-- Activity logging triggers (missing currently)
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger WHERE tgname = 'client_notes_log_activity'
  ) THEN
    CREATE TRIGGER client_notes_log_activity
    AFTER INSERT ON public.client_notes
    FOR EACH ROW
    EXECUTE FUNCTION public.log_client_note_activity();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger WHERE tgname = 'follow_ups_log_activity'
  ) THEN
    CREATE TRIGGER follow_ups_log_activity
    AFTER UPDATE ON public.follow_ups
    FOR EACH ROW
    EXECUTE FUNCTION public.log_follow_up_activity();
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger WHERE tgname = 'clients_log_activity'
  ) THEN
    CREATE TRIGGER clients_log_activity
    AFTER UPDATE ON public.clients
    FOR EACH ROW
    EXECUTE FUNCTION public.log_client_update_activity();
  END IF;
END$$;
