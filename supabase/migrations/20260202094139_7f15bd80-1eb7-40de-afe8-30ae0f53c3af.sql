-- Saved views for the Clients list (per user)
create table if not exists public.client_list_views (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  name text not null,
  filters jsonb not null default '{}'::jsonb,
  is_default boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint client_list_views_user_name_unique unique (user_id, name)
);

alter table public.client_list_views enable row level security;

-- Users can manage their own views
create policy "Users can view own client list views"
on public.client_list_views
for select
using (auth.uid() = user_id);

create policy "Users can create own client list views"
on public.client_list_views
for insert
with check (auth.uid() = user_id);

create policy "Users can update own client list views"
on public.client_list_views
for update
using (auth.uid() = user_id)
with check (auth.uid() = user_id);

create policy "Users can delete own client list views"
on public.client_list_views
for delete
using (auth.uid() = user_id);

-- Admins can view all views (optional; useful for support)
create policy "Admins can view all client list views"
on public.client_list_views
for select
using (public.is_admin(auth.uid()));

-- Keep updated_at fresh
create trigger update_client_list_views_updated_at
before update on public.client_list_views
for each row
execute function public.update_updated_at_column();

-- Indexes for performance
create index if not exists idx_client_list_views_user_id on public.client_list_views(user_id);
create index if not exists idx_client_list_views_default on public.client_list_views(user_id, is_default);
