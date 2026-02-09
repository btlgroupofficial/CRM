-- Enable admin/manager (and owner) access to user avatar objects
-- Bucket: user-avatars (private)

-- Drop existing policies if present (idempotent)
DROP POLICY IF EXISTS "user_avatars_select_authenticated" ON storage.objects;
DROP POLICY IF EXISTS "user_avatars_insert_admin_manager_or_owner" ON storage.objects;
DROP POLICY IF EXISTS "user_avatars_update_admin_manager_or_owner" ON storage.objects;
DROP POLICY IF EXISTS "user_avatars_delete_admin_manager_or_owner" ON storage.objects;

-- Read: allow any authenticated user to read (required for signed URL generation)
CREATE POLICY "user_avatars_select_authenticated"
ON storage.objects
FOR SELECT
TO authenticated
USING (bucket_id = 'user-avatars');

-- Write: allow admins/managers to manage any; allow owners to manage within their own folder
CREATE POLICY "user_avatars_insert_admin_manager_or_owner"
ON storage.objects
FOR INSERT
TO authenticated
WITH CHECK (
  bucket_id = 'user-avatars'
  AND (
    public.is_admin(auth.uid())
    OR public.has_role(auth.uid(), 'manager'::public.app_role)
    OR auth.uid()::text = (storage.foldername(name))[1]
  )
);

CREATE POLICY "user_avatars_update_admin_manager_or_owner"
ON storage.objects
FOR UPDATE
TO authenticated
USING (
  bucket_id = 'user-avatars'
  AND (
    public.is_admin(auth.uid())
    OR public.has_role(auth.uid(), 'manager'::public.app_role)
    OR auth.uid()::text = (storage.foldername(name))[1]
  )
)
WITH CHECK (
  bucket_id = 'user-avatars'
  AND (
    public.is_admin(auth.uid())
    OR public.has_role(auth.uid(), 'manager'::public.app_role)
    OR auth.uid()::text = (storage.foldername(name))[1]
  )
);

CREATE POLICY "user_avatars_delete_admin_manager_or_owner"
ON storage.objects
FOR DELETE
TO authenticated
USING (
  bucket_id = 'user-avatars'
  AND (
    public.is_admin(auth.uid())
    OR public.has_role(auth.uid(), 'manager'::public.app_role)
    OR auth.uid()::text = (storage.foldername(name))[1]
  )
);
