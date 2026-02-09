ALTER TABLE public.profiles
ADD COLUMN IF NOT EXISTS designation TEXT;

COMMENT ON COLUMN public.profiles.designation IS 'Job title / designation for display in UI (e.g., Manager, Agent).';