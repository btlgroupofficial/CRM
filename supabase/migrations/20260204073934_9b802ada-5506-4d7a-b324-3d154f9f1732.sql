-- Add edit tracking to client_notes
ALTER TABLE public.client_notes
ADD COLUMN IF NOT EXISTS edit_count integer NOT NULL DEFAULT 0;

-- Enforce: body can be edited only once and only within 10 minutes of creation.
-- Also keep updated_at in sync for body edits only.
CREATE OR REPLACE FUNCTION public.enforce_client_note_edit_limits()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public'
AS $$
BEGIN
  -- Only enforce limits when body changes
  IF NEW.body IS DISTINCT FROM OLD.body THEN
    -- max 1 edit
    IF COALESCE(OLD.edit_count, 0) >= 1 THEN
      RAISE EXCEPTION 'Note can only be edited once.';
    END IF;

    -- 10 minute window from creation
    IF now() > (OLD.created_at + interval '10 minutes') THEN
      RAISE EXCEPTION 'Edit window expired.';
    END IF;

    NEW.edit_count := COALESCE(OLD.edit_count, 0) + 1;
    NEW.updated_at := now();
  ELSE
    -- Non-body updates should not affect edit_count / updated_at
    NEW.edit_count := COALESCE(OLD.edit_count, 0);
    NEW.updated_at := OLD.updated_at;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_enforce_client_note_edit_limits ON public.client_notes;
CREATE TRIGGER trg_enforce_client_note_edit_limits
BEFORE UPDATE ON public.client_notes
FOR EACH ROW
EXECUTE FUNCTION public.enforce_client_note_edit_limits();
