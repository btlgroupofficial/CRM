-- Allow all authenticated users to manage tags for clients they can access
ALTER TABLE public.client_tags ENABLE ROW LEVEL SECURITY;

-- Insert: user can tag a client they can access
DROP POLICY IF EXISTS "Users can tag accessible clients" ON public.client_tags;
CREATE POLICY "Users can tag accessible clients"
ON public.client_tags
FOR INSERT
TO authenticated
WITH CHECK (
  public.can_access_client(client_id, auth.uid())
);

-- Delete: user can untag a client they can access
DROP POLICY IF EXISTS "Users can untag accessible clients" ON public.client_tags;
CREATE POLICY "Users can untag accessible clients"
ON public.client_tags
FOR DELETE
TO authenticated
USING (
  public.can_access_client(client_id, auth.uid())
);

-- Select policy already exists; keep existing admin management policy in place.
