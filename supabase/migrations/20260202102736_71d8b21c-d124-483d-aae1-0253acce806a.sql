-- Soft delete support for follow_ups
ALTER TABLE public.follow_ups
ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_follow_ups_deleted_at ON public.follow_ups (deleted_at);

-- Replace overly restrictive UPDATE policy with role-based access
DROP POLICY IF EXISTS "Users can update their own follow-ups" ON public.follow_ups;

CREATE POLICY "Users can update follow-ups for assigned clients"
ON public.follow_ups
FOR UPDATE
USING (
  is_admin(auth.uid())
  OR created_by = auth.uid()
  OR (
    can_access_client(client_id, auth.uid())
    AND (
      has_role(auth.uid(), 'manager')
      OR has_role(auth.uid(), 'staff')
    )
  )
)
WITH CHECK (
  is_admin(auth.uid())
  OR created_by = auth.uid()
  OR (
    can_access_client(client_id, auth.uid())
    AND (
      has_role(auth.uid(), 'manager')
      OR has_role(auth.uid(), 'staff')
    )
  )
);

-- Optional: ensure deleted follow-ups are not visible by default (app will also filter)
-- (No change to SELECT policy here to avoid breaking existing flows; filtering handled in queries.)
