-- 1) Columns for avatar paths/urls
ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS avatar_url text;

ALTER TABLE public.clients
  ADD COLUMN IF NOT EXISTS avatar_url text;

-- 2) Storage buckets
insert into storage.buckets (id, name, public)
values ('user-avatars', 'user-avatars', false)
on conflict (id) do nothing;

insert into storage.buckets (id, name, public)
values ('client-avatars', 'client-avatars', false)
on conflict (id) do nothing;

-- 3) Policies (authenticated users can view)
DO $$
BEGIN
  -- SELECT policies
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname='storage' AND tablename='objects' AND policyname='Authenticated users can view user avatars'
  ) THEN
    CREATE POLICY "Authenticated users can view user avatars"
    ON storage.objects
    FOR SELECT
    TO authenticated
    USING (bucket_id = 'user-avatars');
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname='storage' AND tablename='objects' AND policyname='Authenticated users can view client avatars'
  ) THEN
    CREATE POLICY "Authenticated users can view client avatars"
    ON storage.objects
    FOR SELECT
    TO authenticated
    USING (bucket_id = 'client-avatars');
  END IF;

  -- User avatar write policies (path: {userId}/filename)
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname='storage' AND tablename='objects' AND policyname='Users can upload their own avatar'
  ) THEN
    CREATE POLICY "Users can upload their own avatar"
    ON storage.objects
    FOR INSERT
    TO authenticated
    WITH CHECK (
      bucket_id = 'user-avatars'
      AND auth.uid()::text = (storage.foldername(name))[1]
    );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname='storage' AND tablename='objects' AND policyname='Users can update their own avatar'
  ) THEN
    CREATE POLICY "Users can update their own avatar"
    ON storage.objects
    FOR UPDATE
    TO authenticated
    USING (
      bucket_id = 'user-avatars'
      AND auth.uid()::text = (storage.foldername(name))[1]
    );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname='storage' AND tablename='objects' AND policyname='Users can delete their own avatar'
  ) THEN
    CREATE POLICY "Users can delete their own avatar"
    ON storage.objects
    FOR DELETE
    TO authenticated
    USING (
      bucket_id = 'user-avatars'
      AND auth.uid()::text = (storage.foldername(name))[1]
    );
  END IF;

  -- Client avatar write policies (path: {clientId}/filename)
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname='storage' AND tablename='objects' AND policyname='Users can upload client avatars'
  ) THEN
    CREATE POLICY "Users can upload client avatars"
    ON storage.objects
    FOR INSERT
    TO authenticated
    WITH CHECK (
      bucket_id = 'client-avatars'
      AND public.can_access_client(((storage.foldername(name))[1])::uuid, auth.uid())
    );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname='storage' AND tablename='objects' AND policyname='Users can update client avatars'
  ) THEN
    CREATE POLICY "Users can update client avatars"
    ON storage.objects
    FOR UPDATE
    TO authenticated
    USING (
      bucket_id = 'client-avatars'
      AND public.can_access_client(((storage.foldername(name))[1])::uuid, auth.uid())
    );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname='storage' AND tablename='objects' AND policyname='Users can delete client avatars'
  ) THEN
    CREATE POLICY "Users can delete client avatars"
    ON storage.objects
    FOR DELETE
    TO authenticated
    USING (
      bucket_id = 'client-avatars'
      AND public.can_access_client(((storage.foldername(name))[1])::uuid, auth.uid())
    );
  END IF;
END $$;