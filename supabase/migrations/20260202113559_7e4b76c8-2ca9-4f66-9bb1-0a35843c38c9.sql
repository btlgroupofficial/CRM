-- Allow all authenticated users to create clients (with ownership recorded)

-- Ensure RLS is enabled (safe if already enabled)
ALTER TABLE public.clients ENABLE ROW LEVEL SECURITY;

-- Policy: any authenticated user can INSERT a client, but must set created_by to themselves
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'clients'
      AND policyname = 'clients_insert_authenticated'
  ) THEN
    CREATE POLICY clients_insert_authenticated
    ON public.clients
    FOR INSERT
    TO authenticated
    WITH CHECK (created_by = auth.uid());
  END IF;
END $$;
