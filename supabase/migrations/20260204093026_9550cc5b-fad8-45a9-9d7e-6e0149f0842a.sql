-- 1) Allow all authenticated users to view profiles (needed for showing assigned user names)
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'profiles'
      AND policyname = 'Authenticated can view profiles'
  ) THEN
    CREATE POLICY "Authenticated can view profiles"
    ON public.profiles
    FOR SELECT
    USING (auth.uid() IS NOT NULL);
  END IF;
END $$;

-- 2) Restrict what Staff/Viewer can change on clients
-- Viewer: no updates
-- Staff: only allowed to change the client.status field (and updated_at)
CREATE OR REPLACE FUNCTION public.enforce_client_update_restrictions()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  -- Disallow viewers from updating any client fields
  IF public.has_role(auth.uid(), 'viewer'::public.app_role) THEN
    RAISE EXCEPTION 'Viewers are not allowed to update clients';
  END IF;

  -- Staff can only change status (plus updated_at which is system-managed)
  IF public.has_role(auth.uid(), 'staff'::public.app_role) THEN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
      -- status changed: verify nothing else changed
      IF NEW.name IS DISTINCT FROM OLD.name
        OR NEW.email IS DISTINCT FROM OLD.email
        OR NEW.phone IS DISTINCT FROM OLD.phone
        OR NEW.query_type IS DISTINCT FROM OLD.query_type
        OR NEW.address IS DISTINCT FROM OLD.address
        OR NEW.division IS DISTINCT FROM OLD.division
        OR NEW.district IS DISTINCT FROM OLD.district
        OR NEW.upozilla IS DISTINCT FROM OLD.upozilla
        OR NEW.category IS DISTINCT FROM OLD.category
        OR NEW.notes IS DISTINCT FROM OLD.notes
        OR NEW.avatar_url IS DISTINCT FROM OLD.avatar_url
        OR NEW.created_by IS DISTINCT FROM OLD.created_by
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
        THEN
        RAISE EXCEPTION 'Staff can only update client status';
      END IF;
    ELSE
      -- no status change: staff can't update anything
      RAISE EXCEPTION 'Staff can only update client status';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_enforce_client_update_restrictions ON public.clients;
CREATE TRIGGER trg_enforce_client_update_restrictions
BEFORE UPDATE ON public.clients
FOR EACH ROW
EXECUTE FUNCTION public.enforce_client_update_restrictions();

-- Note: admins/managers retain existing UPDATE rights via RLS policies.
