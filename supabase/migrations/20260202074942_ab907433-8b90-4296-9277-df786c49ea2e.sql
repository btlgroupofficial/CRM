-- Client dashboard backend support: notes, reschedules, activity, permissions, realtime

-- 0) Helper: access predicate for a client (admins OR directly assigned OR team-assigned)
create or replace function public.can_access_client(_client_id uuid, _user_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select
    public.is_admin(_user_id)
    or exists (
      select 1
      from public.client_assignments ca
      where ca.client_id = _client_id
        and ca.user_id = _user_id
    )
    or exists (
      select 1
      from public.client_team_assignments cta
      join public.team_members tm on tm.team_id = cta.team_id
      where cta.client_id = _client_id
        and tm.user_id = _user_id
    );
$$;

-- 1) Notes table
create table if not exists public.client_notes (
  id uuid primary key default gen_random_uuid(),
  client_id uuid not null references public.clients(id) on delete cascade,
  author_id uuid not null,
  body text not null,
  created_at timestamptz not null default now()
);

alter table public.client_notes enable row level security;

create policy "client_notes_select_access"
on public.client_notes
for select
to authenticated
using (public.can_access_client(client_id, auth.uid()));

create policy "client_notes_insert_access"
on public.client_notes
for insert
to authenticated
with check (public.can_access_client(client_id, auth.uid()) and author_id = auth.uid());

-- Immutable notes by default; admins can delete if needed (no update policy)
create policy "client_notes_delete_admin"
on public.client_notes
for delete
to authenticated
using (public.is_admin(auth.uid()));

create index if not exists idx_client_notes_client_id_created_at
on public.client_notes (client_id, created_at desc);

-- 2) Reschedule history
create table if not exists public.follow_up_reschedules (
  id uuid primary key default gen_random_uuid(),
  follow_up_id uuid not null references public.follow_ups(id) on delete cascade,
  client_id uuid not null references public.clients(id) on delete cascade,
  old_scheduled_at timestamptz not null,
  new_scheduled_at timestamptz not null,
  rescheduled_by uuid not null,
  reason text,
  created_at timestamptz not null default now()
);

alter table public.follow_up_reschedules enable row level security;

create policy "follow_up_reschedules_select_access"
on public.follow_up_reschedules
for select
to authenticated
using (public.can_access_client(client_id, auth.uid()));

create policy "follow_up_reschedules_insert_access"
on public.follow_up_reschedules
for insert
to authenticated
with check (
  public.can_access_client(client_id, auth.uid())
  and rescheduled_by = auth.uid()
);

create index if not exists idx_follow_up_reschedules_client_id_created_at
on public.follow_up_reschedules (client_id, created_at desc);

create index if not exists idx_follow_up_reschedules_follow_up_id_created_at
on public.follow_up_reschedules (follow_up_id, created_at desc);

-- 3) Client activity
create table if not exists public.client_activity (
  id uuid primary key default gen_random_uuid(),
  client_id uuid not null references public.clients(id) on delete cascade,
  actor_id uuid,
  event_type text not null,
  event_at timestamptz not null default now(),
  metadata jsonb
);

alter table public.client_activity enable row level security;

create policy "client_activity_select_access"
on public.client_activity
for select
to authenticated
using (public.can_access_client(client_id, auth.uid()));

-- Allow inserts from authenticated only when actor is self and user can access client
create policy "client_activity_insert_access"
on public.client_activity
for insert
to authenticated
with check (
  actor_id = auth.uid()
  and public.can_access_client(client_id, auth.uid())
);

create index if not exists idx_client_activity_client_id_event_at
on public.client_activity (client_id, event_at desc);

-- 4) Permission updates

-- 4a) client_assignments: allow anyone who can access the client to see all assignments for that client
create policy "client_assignments_select_client_access"
on public.client_assignments
for select
to authenticated
using (
  public.is_admin(auth.uid())
  or public.can_access_client(client_id, auth.uid())
);

-- 4b) clients: allow assigned/team members to update clients (UI will limit fields)
create policy "clients_update_assigned_or_team"
on public.clients
for update
to authenticated
using (public.can_access_client(id, auth.uid()))
with check (public.can_access_client(id, auth.uid()));

-- 5) Triggers to write activity records

create or replace function public.log_client_note_activity()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.client_activity (client_id, actor_id, event_type, event_at, metadata)
  values (
    new.client_id,
    new.author_id,
    'note_added',
    new.created_at,
    jsonb_build_object('note_id', new.id)
  );
  return new;
end;
$$;

create or replace function public.log_follow_up_activity()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  _event_type text;
  _meta jsonb;
begin
  -- status change to completed
  if (new.status is distinct from old.status) and new.status = 'completed' then
    _event_type := 'follow_up_completed';
    _meta := jsonb_build_object('follow_up_id', new.id, 'from_status', old.status, 'to_status', new.status);
  end if;

  -- scheduled_at change indicates reschedule
  if (new.scheduled_at is distinct from old.scheduled_at) then
    -- If status wasn't set explicitly, we still log as rescheduled
    _event_type := coalesce(_event_type, 'follow_up_rescheduled');
    _meta := coalesce(_meta, '{}'::jsonb) || jsonb_build_object(
      'follow_up_id', new.id,
      'from', old.scheduled_at,
      'to', new.scheduled_at
    );
  end if;

  if _event_type is not null then
    insert into public.client_activity (client_id, actor_id, event_type, event_at, metadata)
    values (
      new.client_id,
      auth.uid(),
      _event_type,
      now(),
      _meta
    );
  end if;

  return new;
end;
$$;

create or replace function public.log_client_update_activity()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if new.status is distinct from old.status then
    insert into public.client_activity (client_id, actor_id, event_type, event_at, metadata)
    values (
      new.id,
      auth.uid(),
      'client_status_changed',
      now(),
      jsonb_build_object('from', old.status, 'to', new.status)
    );
  end if;

  return new;
end;
$$;

-- Ensure updated_at stays current (existing helper already present)
-- Add triggers only if not already present

do $$
begin
  if not exists (
    select 1
    from pg_trigger
    where tgname = 'trg_clients_updated_at'
  ) then
    create trigger trg_clients_updated_at
    before update on public.clients
    for each row
    execute function public.update_updated_at_column();
  end if;

  if not exists (
    select 1
    from pg_trigger
    where tgname = 'trg_follow_ups_updated_at'
  ) then
    create trigger trg_follow_ups_updated_at
    before update on public.follow_ups
    for each row
    execute function public.update_updated_at_column();
  end if;

  if not exists (
    select 1
    from pg_trigger
    where tgname = 'trg_client_notes_activity'
  ) then
    create trigger trg_client_notes_activity
    after insert on public.client_notes
    for each row
    execute function public.log_client_note_activity();
  end if;

  if not exists (
    select 1
    from pg_trigger
    where tgname = 'trg_follow_ups_activity'
  ) then
    create trigger trg_follow_ups_activity
    after update on public.follow_ups
    for each row
    execute function public.log_follow_up_activity();
  end if;

  if not exists (
    select 1
    from pg_trigger
    where tgname = 'trg_clients_activity'
  ) then
    create trigger trg_clients_activity
    after update on public.clients
    for each row
    execute function public.log_client_update_activity();
  end if;
end $$;

-- 6) Realtime publication
alter publication supabase_realtime add table public.follow_ups;
alter publication supabase_realtime add table public.client_notes;
alter publication supabase_realtime add table public.follow_up_reschedules;
alter publication supabase_realtime add table public.client_activity;
