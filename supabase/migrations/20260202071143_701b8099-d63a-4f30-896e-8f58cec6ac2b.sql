-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create app_role enum
CREATE TYPE public.app_role AS ENUM ('super_admin', 'admin', 'manager', 'staff', 'viewer');

-- Create user_roles table
CREATE TABLE public.user_roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL,
  role public.app_role NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by UUID,
  UNIQUE(user_id, role)
);

ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;

-- Security definer function to check roles
CREATE OR REPLACE FUNCTION public.has_role(_user_id UUID, _role public.app_role)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.user_roles
    WHERE user_id = _user_id
      AND role = _role
  )
$$;

-- Check if user has any of the admin roles
CREATE OR REPLACE FUNCTION public.is_admin(_user_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.user_roles
    WHERE user_id = _user_id
      AND role IN ('super_admin', 'admin')
  )
$$;

-- Get user's highest role
CREATE OR REPLACE FUNCTION public.get_user_role(_user_id UUID)
RETURNS public.app_role
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT role
  FROM public.user_roles
  WHERE user_id = _user_id
  ORDER BY CASE role
    WHEN 'super_admin' THEN 1
    WHEN 'admin' THEN 2
    WHEN 'manager' THEN 3
    WHEN 'staff' THEN 4
    WHEN 'viewer' THEN 5
  END
  LIMIT 1
$$;

-- RLS for user_roles: only admins can view/manage
CREATE POLICY "Admins can view all user roles"
ON public.user_roles FOR SELECT
USING (public.is_admin(auth.uid()));

CREATE POLICY "Admins can insert user roles"
ON public.user_roles FOR INSERT
WITH CHECK (public.is_admin(auth.uid()));

CREATE POLICY "Admins can update user roles"
ON public.user_roles FOR UPDATE
USING (public.is_admin(auth.uid()));

CREATE POLICY "Admins can delete user roles"
ON public.user_roles FOR DELETE
USING (public.is_admin(auth.uid()));

-- Create profiles table
CREATE TABLE public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  full_name TEXT,
  phone TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users can view own profile"
ON public.profiles FOR SELECT
USING (auth.uid() = id);

CREATE POLICY "Users can update own profile"
ON public.profiles FOR UPDATE
USING (auth.uid() = id);

CREATE POLICY "Admins can view all profiles"
ON public.profiles FOR SELECT
USING (public.is_admin(auth.uid()));

CREATE POLICY "Admins can insert profiles"
ON public.profiles FOR INSERT
WITH CHECK (public.is_admin(auth.uid()));

-- Auto-update updated_at
CREATE OR REPLACE FUNCTION public.update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_profiles_updated_at
BEFORE UPDATE ON public.profiles
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();

-- Create teams table
CREATE TABLE public.teams (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  description TEXT,
  manager_id UUID REFERENCES auth.users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.teams ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Admins and managers can view teams"
ON public.teams FOR SELECT
USING (
  public.is_admin(auth.uid()) OR
  manager_id = auth.uid()
);

CREATE POLICY "Admins can manage teams"
ON public.teams FOR ALL
USING (public.is_admin(auth.uid()));

CREATE TRIGGER update_teams_updated_at
BEFORE UPDATE ON public.teams
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();

-- Create team_members table
CREATE TABLE public.team_members (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  team_id UUID NOT NULL REFERENCES public.teams(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(team_id, user_id)
);

ALTER TABLE public.team_members ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Team members and admins can view memberships"
ON public.team_members FOR SELECT
USING (
  public.is_admin(auth.uid()) OR
  user_id = auth.uid() OR
  EXISTS (
    SELECT 1 FROM public.teams
    WHERE teams.id = team_members.team_id
      AND teams.manager_id = auth.uid()
  )
);

CREATE POLICY "Admins and managers can manage team members"
ON public.team_members FOR ALL
USING (
  public.is_admin(auth.uid()) OR
  EXISTS (
    SELECT 1 FROM public.teams
    WHERE teams.id = team_members.team_id
      AND teams.manager_id = auth.uid()
  )
);

-- Create clients table (without RLS policies that reference client_assignments yet)
CREATE TABLE public.clients (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  phone TEXT,
  email TEXT,
  query_type TEXT,
  address TEXT,
  division TEXT,
  district TEXT,
  upozilla TEXT,
  category TEXT,
  status TEXT DEFAULT 'new',
  notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by UUID NOT NULL REFERENCES auth.users(id)
);

ALTER TABLE public.clients ENABLE ROW LEVEL SECURITY;

CREATE TRIGGER update_clients_updated_at
BEFORE UPDATE ON public.clients
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();

-- Create client_assignments table (user assignments)
CREATE TABLE public.client_assignments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID NOT NULL REFERENCES public.clients(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  assigned_by UUID REFERENCES auth.users(id),
  UNIQUE(client_id, user_id)
);

ALTER TABLE public.client_assignments ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Admins can manage client assignments"
ON public.client_assignments FOR ALL
USING (public.is_admin(auth.uid()));

CREATE POLICY "Users can view their own assignments"
ON public.client_assignments FOR SELECT
USING (user_id = auth.uid() OR public.is_admin(auth.uid()));

-- Create client_team_assignments table (team assignments)
CREATE TABLE public.client_team_assignments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID NOT NULL REFERENCES public.clients(id) ON DELETE CASCADE,
  team_id UUID NOT NULL REFERENCES public.teams(id) ON DELETE CASCADE,
  assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  assigned_by UUID REFERENCES auth.users(id),
  UNIQUE(client_id, team_id)
);

ALTER TABLE public.client_team_assignments ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Admins can manage team client assignments"
ON public.client_team_assignments FOR ALL
USING (public.is_admin(auth.uid()));

CREATE POLICY "Team members can view team assignments"
ON public.client_team_assignments FOR SELECT
USING (
  public.is_admin(auth.uid()) OR
  EXISTS (
    SELECT 1 FROM public.team_members
    WHERE team_members.team_id = client_team_assignments.team_id
      AND team_members.user_id = auth.uid()
  )
);

-- NOW add RLS policies for clients that depend on assignments tables
CREATE POLICY "Admins can view all clients"
ON public.clients FOR SELECT
USING (public.is_admin(auth.uid()));

CREATE POLICY "Admins can manage all clients"
ON public.clients FOR ALL
USING (public.is_admin(auth.uid()));

CREATE POLICY "Users can view assigned clients"
ON public.clients FOR SELECT
USING (
  EXISTS (
    SELECT 1 FROM public.client_assignments
    WHERE client_assignments.client_id = clients.id
      AND client_assignments.user_id = auth.uid()
  ) OR
  EXISTS (
    SELECT 1 FROM public.client_team_assignments cta
    INNER JOIN public.team_members tm ON tm.team_id = cta.team_id
    WHERE cta.client_id = clients.id
      AND tm.user_id = auth.uid()
  )
);

-- Create custom_fields table (dynamic client fields)
CREATE TABLE public.custom_fields (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  field_name TEXT NOT NULL UNIQUE,
  field_type TEXT NOT NULL DEFAULT 'text',
  options JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.custom_fields ENABLE ROW LEVEL SECURITY;

CREATE POLICY "All authenticated users can view custom fields"
ON public.custom_fields FOR SELECT
USING (auth.uid() IS NOT NULL);

CREATE POLICY "Admins can manage custom fields"
ON public.custom_fields FOR ALL
USING (public.is_admin(auth.uid()));

-- Create client_custom_data table (stores custom field values)
CREATE TABLE public.client_custom_data (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID NOT NULL REFERENCES public.clients(id) ON DELETE CASCADE,
  field_id UUID NOT NULL REFERENCES public.custom_fields(id) ON DELETE CASCADE,
  value TEXT,
  UNIQUE(client_id, field_id)
);

ALTER TABLE public.client_custom_data ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Admins can manage client custom data"
ON public.client_custom_data FOR ALL
USING (public.is_admin(auth.uid()));

CREATE POLICY "Users can view custom data for assigned clients"
ON public.client_custom_data FOR SELECT
USING (
  EXISTS (
    SELECT 1 FROM public.clients
    WHERE clients.id = client_custom_data.client_id
      AND (
        public.is_admin(auth.uid()) OR
        EXISTS (
          SELECT 1 FROM public.client_assignments
          WHERE client_assignments.client_id = clients.id
            AND client_assignments.user_id = auth.uid()
        ) OR
        EXISTS (
          SELECT 1 FROM public.client_team_assignments cta
          INNER JOIN public.team_members tm ON tm.team_id = cta.team_id
          WHERE cta.client_id = clients.id
            AND tm.user_id = auth.uid()
        )
      )
  )
);

-- Create follow_ups table
CREATE TABLE public.follow_ups (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID NOT NULL REFERENCES public.clients(id) ON DELETE CASCADE,
  scheduled_at TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  notes TEXT,
  completed_at TIMESTAMPTZ,
  created_by UUID NOT NULL REFERENCES auth.users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.follow_ups ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Admins can manage all follow-ups"
ON public.follow_ups FOR ALL
USING (public.is_admin(auth.uid()));

CREATE POLICY "Users can view follow-ups for assigned clients"
ON public.follow_ups FOR SELECT
USING (
  created_by = auth.uid() OR
  public.is_admin(auth.uid()) OR
  EXISTS (
    SELECT 1 FROM public.client_assignments
    WHERE client_assignments.client_id = follow_ups.client_id
      AND client_assignments.user_id = auth.uid()
  ) OR
  EXISTS (
    SELECT 1 FROM public.client_team_assignments cta
    INNER JOIN public.team_members tm ON tm.team_id = cta.team_id
    WHERE cta.client_id = follow_ups.client_id
      AND tm.user_id = auth.uid()
  )
);

CREATE POLICY "Users can create follow-ups for assigned clients"
ON public.follow_ups FOR INSERT
WITH CHECK (
  created_by = auth.uid() AND (
    public.is_admin(auth.uid()) OR
    EXISTS (
      SELECT 1 FROM public.client_assignments
      WHERE client_assignments.client_id = follow_ups.client_id
        AND client_assignments.user_id = auth.uid()
    ) OR
    EXISTS (
      SELECT 1 FROM public.client_team_assignments cta
      INNER JOIN public.team_members tm ON tm.team_id = cta.team_id
      WHERE cta.client_id = follow_ups.client_id
        AND tm.user_id = auth.uid()
    )
  )
);

CREATE POLICY "Users can update their own follow-ups"
ON public.follow_ups FOR UPDATE
USING (created_by = auth.uid() OR public.is_admin(auth.uid()));

CREATE TRIGGER update_follow_ups_updated_at
BEFORE UPDATE ON public.follow_ups
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();

-- Create tags table
CREATE TABLE public.tags (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL UNIQUE,
  color TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.tags ENABLE ROW LEVEL SECURITY;

CREATE POLICY "All authenticated users can view tags"
ON public.tags FOR SELECT
USING (auth.uid() IS NOT NULL);

CREATE POLICY "Admins can manage tags"
ON public.tags FOR ALL
USING (public.is_admin(auth.uid()));

-- Create client_tags junction table
CREATE TABLE public.client_tags (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID NOT NULL REFERENCES public.clients(id) ON DELETE CASCADE,
  tag_id UUID NOT NULL REFERENCES public.tags(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(client_id, tag_id)
);

ALTER TABLE public.client_tags ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users can view tags on assigned clients"
ON public.client_tags FOR SELECT
USING (
  public.is_admin(auth.uid()) OR
  EXISTS (
    SELECT 1 FROM public.client_assignments
    WHERE client_assignments.client_id = client_tags.client_id
      AND client_assignments.user_id = auth.uid()
  ) OR
  EXISTS (
    SELECT 1 FROM public.client_team_assignments cta
    INNER JOIN public.team_members tm ON tm.team_id = cta.team_id
    WHERE cta.client_id = client_tags.client_id
      AND tm.user_id = auth.uid()
  )
);

CREATE POLICY "Admins can manage client tags"
ON public.client_tags FOR ALL
USING (public.is_admin(auth.uid()));