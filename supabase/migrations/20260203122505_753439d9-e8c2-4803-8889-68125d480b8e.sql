-- Create client categories table
CREATE TABLE IF NOT EXISTS public.client_categories (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  color text NULL,
  sort_order integer NOT NULL DEFAULT 0,
  created_by uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT client_categories_name_unique UNIQUE (name)
);

-- Enable RLS
ALTER TABLE public.client_categories ENABLE ROW LEVEL SECURITY;

-- Policies
-- Anyone authenticated can view categories
CREATE POLICY "Authenticated can view client categories"
ON public.client_categories
FOR SELECT
TO authenticated
USING (auth.uid() IS NOT NULL);

-- Admins + managers can manage categories
CREATE POLICY "Admins and managers can insert client categories"
ON public.client_categories
FOR INSERT
TO authenticated
WITH CHECK ((created_by = auth.uid()) AND (public.is_admin(auth.uid()) OR public.has_role(auth.uid(), 'manager'::public.app_role)));

CREATE POLICY "Admins and managers can update client categories"
ON public.client_categories
FOR UPDATE
TO authenticated
USING (public.is_admin(auth.uid()) OR public.has_role(auth.uid(), 'manager'::public.app_role))
WITH CHECK (public.is_admin(auth.uid()) OR public.has_role(auth.uid(), 'manager'::public.app_role));

CREATE POLICY "Admins and managers can delete client categories"
ON public.client_categories
FOR DELETE
TO authenticated
USING (public.is_admin(auth.uid()) OR public.has_role(auth.uid(), 'manager'::public.app_role));

-- Trigger to keep updated_at fresh
DROP TRIGGER IF EXISTS update_client_categories_updated_at ON public.client_categories;
CREATE TRIGGER update_client_categories_updated_at
BEFORE UPDATE ON public.client_categories
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();

-- Useful index for ordering
CREATE INDEX IF NOT EXISTS idx_client_categories_sort_order ON public.client_categories (sort_order, name);

-- Auto-import existing client categories (safe; ignores null/empty; avoids duplicates)
INSERT INTO public.client_categories (name, created_by, sort_order)
SELECT DISTINCT trim(c.category) AS name,
       auth.uid()::uuid, -- placeholder, will be overridden below in the update step
       0
FROM public.clients c
WHERE c.category IS NOT NULL
  AND length(trim(c.category)) > 0
ON CONFLICT (name) DO NOTHING;

-- Since migrations run without an authenticated user, set created_by to a stable value
-- Use the first super_admin if present; otherwise keep existing created_by.
WITH sa AS (
  SELECT user_id
  FROM public.user_roles
  WHERE role = 'super_admin'
  ORDER BY created_at ASC
  LIMIT 1
)
UPDATE public.client_categories cc
SET created_by = COALESCE((SELECT user_id FROM sa), cc.created_by)
WHERE cc.created_by IS NULL OR cc.created_by = '00000000-0000-0000-0000-000000000000'::uuid;