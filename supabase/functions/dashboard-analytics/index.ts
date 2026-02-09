import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.93.3'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

type AppRole = 'super_admin' | 'admin' | 'manager' | 'staff' | 'viewer'
type Scope = 'overall' | 'me'

function isRole(role: unknown): role is AppRole {
  return role === 'super_admin' || role === 'admin' || role === 'manager' || role === 'staff' || role === 'viewer'
}

function canViewOverall(role: AppRole) {
  return role === 'super_admin' || role === 'admin' || role === 'manager'
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })
}

function isoDate(d: Date) {
  return d.toISOString().slice(0, 10)
}

function startOfDay(d: Date) {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate())
}

function addDays(d: Date, days: number) {
  const x = new Date(d)
  x.setDate(x.getDate() + days)
  return x
}

async function getRequester(req: Request) {
  const authHeader = req.headers.get('Authorization')
  if (!authHeader?.startsWith('Bearer ')) return { error: 'Missing authorization header' as const }

  const supabaseAuth = createClient(
    Deno.env.get('SUPABASE_URL') ?? '',
    Deno.env.get('SUPABASE_ANON_KEY') ?? '',
    { global: { headers: { Authorization: authHeader } } },
  )

  const token = authHeader.replace('Bearer ', '')
  const { data: claimsData, error: claimsError } = await supabaseAuth.auth.getClaims(token)
  if (claimsError || !claimsData?.claims?.sub) {
    console.error('JWT claims verification failed:', claimsError)
    return { error: 'Unauthorized' as const }
  }

  return {
    authHeader,
    requesterId: claimsData.claims.sub,
    supabaseAuth,
  }
}

async function getUserRole(supabaseAdmin: any, userId: string): Promise<AppRole | null> {
  // Types for rpc are not available in edge runtime; keep it permissive.
  const { data, error } = await supabaseAdmin.rpc('get_user_role' as any, { _user_id: userId } as any)
  if (error) return null
  if (!isRole(data)) return null
  return data
}

type ActivityRow = {
  id: string
  event_at: string
  event_type: string
  actor_id: string | null
  client_id: string
  metadata: unknown
}

type ProfileRow = { id: string; full_name: string | null; email: string; avatar_url: string | null }

function safeMetaString(meta: unknown): string | null {
  try {
    if (!meta || typeof meta !== 'object') return null
    const m = meta as Record<string, unknown>
    const from = typeof m.from === 'string' ? m.from : null
    const to = typeof m.to === 'string' ? m.to : null
    if (from && to) return `${from} → ${to}`
    const oldS = typeof m.old_scheduled_at === 'string' ? m.old_scheduled_at : null
    const newS = typeof m.new_scheduled_at === 'string' ? m.new_scheduled_at : null
    if (oldS && newS) return `Rescheduled ${oldS} → ${newS}`
    return null
  } catch {
    return null
  }
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })

  try {
    const requester = await getRequester(req)
    if ('error' in requester) return json({ error: requester.error }, requester.error === 'Unauthorized' ? 401 : 401)

    const supabaseAdmin: any = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
    )

    const body = await req.json().catch(() => ({}))
    const rangeDays = Math.min(Math.max(Number(body?.rangeDays ?? 7), 1), 30)
    const scope: Scope = body?.scope === 'overall' ? 'overall' : 'me'

    const role = await getUserRole(supabaseAdmin, requester.requesterId)
    if (!role) return json({ error: 'Unable to determine user role' }, 403)
    if (scope === 'overall' && !canViewOverall(role)) return json({ error: 'Forbidden' }, 403)

    const end = addDays(startOfDay(new Date()), 1) // exclusive
    const start = addDays(end, -rangeDays)

    const seriesByDate = new Map<string, {
      date: string
      newClients: number
      confirmedTransitions: number
      followUpsCompleted: number
      followUpsScheduled: number
    }>()

    for (let i = 0; i < rangeDays; i++) {
      const d = isoDate(addDays(start, i))
      seriesByDate.set(d, { date: d, newClients: 0, confirmedTransitions: 0, followUpsCompleted: 0, followUpsScheduled: 0 })
    }

    const sb: any = scope === 'overall' ? supabaseAdmin : requester.supabaseAuth

    const [
      { data: newClients, error: newClientsErr },
      { data: confirmedActs, error: confirmedActsErr },
      { data: followUpsScheduled, error: fuSchedErr },
      { data: followUpsCompleted, error: fuDoneErr },
    ] = await Promise.all([
      sb
        .from('clients')
        .select('id,created_at')
        .gte('created_at', start.toISOString())
        .lt('created_at', end.toISOString()),
      sb
        .from('client_activity')
        .select('id,event_at,event_type,actor_id,client_id,metadata')
        .eq('event_type', 'client_status_changed')
        .filter('metadata->>to', 'eq', 'confirmed')
        .gte('event_at', start.toISOString())
        .lt('event_at', end.toISOString()),
      sb
        .from('follow_ups')
        .select('id,created_at')
        .gte('created_at', start.toISOString())
        .lt('created_at', end.toISOString())
        .is('deleted_at', null),
      sb
        .from('follow_ups')
        .select('id,completed_at')
        .eq('status', 'completed')
        .gte('completed_at', start.toISOString())
        .lt('completed_at', end.toISOString())
        .is('deleted_at', null),
    ])

    if (newClientsErr) throw newClientsErr
    if (confirmedActsErr) throw confirmedActsErr
    if (fuSchedErr) throw fuSchedErr
    if (fuDoneErr) throw fuDoneErr

    for (const c of (newClients ?? []) as Array<{ created_at: string }>) {
      const d = c.created_at.slice(0, 10)
      const row = seriesByDate.get(d)
      if (row) row.newClients += 1
    }

    for (const a of (confirmedActs ?? []) as ActivityRow[]) {
      const d = a.event_at.slice(0, 10)
      const row = seriesByDate.get(d)
      if (row) row.confirmedTransitions += 1
    }

    for (const fu of (followUpsScheduled ?? []) as Array<{ created_at: string }>) {
      const d = fu.created_at.slice(0, 10)
      const row = seriesByDate.get(d)
      if (row) row.followUpsScheduled += 1
    }

    for (const fu of (followUpsCompleted ?? []) as Array<{ completed_at: string | null }>) {
      const d = (fu.completed_at ?? '').slice(0, 10)
      const row = seriesByDate.get(d)
      if (row) row.followUpsCompleted += 1
    }

    const series = Array.from(seriesByDate.values()).sort((a, b) => (a.date < b.date ? -1 : 1))

    const totalNew = series.reduce((s, x) => s + x.newClients, 0)
    const totalConfirmedTransitions = series.reduce((s, x) => s + x.confirmedTransitions, 0)
    const totalFollowUpsScheduled = series.reduce((s, x) => s + x.followUpsScheduled, 0)
    const totalFollowUpsCompleted = series.reduce((s, x) => s + x.followUpsCompleted, 0)

    const conversionRate = totalNew > 0 ? Math.round((totalConfirmedTransitions / totalNew) * 100) : 0
    const followUpCompletionRate =
      totalFollowUpsScheduled > 0 ? Math.round((totalFollowUpsCompleted / totalFollowUpsScheduled) * 100) : 0

    const today = startOfDay(new Date())
    const { count: missedCount, error: missedErr } = await sb
      .from('follow_ups')
      .select('id', { head: true, count: 'exact' })
      .eq('status', 'pending')
      .lt('scheduled_at', today.toISOString())
      .is('deleted_at', null)
    if (missedErr) throw missedErr

    const [
      { data: activityRows, error: activityErr },
      { data: recentClients, error: recentClientsErr },
      { data: recentFollowUps, error: recentFollowUpsErr },
    ] = await Promise.all([
      sb
        .from('client_activity')
        .select('id,event_at,event_type,actor_id,client_id,metadata')
        .gte('event_at', start.toISOString())
        .lt('event_at', end.toISOString())
        .order('event_at', { ascending: false })
        .limit(50),
      sb
        .from('clients')
        .select('id,name,created_at,created_by')
        .gte('created_at', start.toISOString())
        .lt('created_at', end.toISOString())
        .order('created_at', { ascending: false })
        .limit(50),
      sb
        .from('follow_ups')
        .select('id,client_id,created_at,created_by')
        .gte('created_at', start.toISOString())
        .lt('created_at', end.toISOString())
        .order('created_at', { ascending: false })
        .limit(50)
        .is('deleted_at', null),
    ])
    if (activityErr) throw activityErr
    if (recentClientsErr) throw recentClientsErr
    if (recentFollowUpsErr) throw recentFollowUpsErr

    const normalizedActivity = ((activityRows ?? []) as ActivityRow[]).map((a) => ({
      id: a.id,
      event_at: a.event_at,
      event_type: a.event_type,
      actor_id: a.actor_id,
      client_id: a.client_id,
      details: safeMetaString(a.metadata),
    }))

    const normalizedClients =
      ((recentClients ?? []) as Array<{ id: string; name: string; created_at: string; created_by: string }>).map((c) => ({
        id: `client_created:${c.id}`,
        event_at: c.created_at,
        event_type: 'client_created',
        actor_id: c.created_by,
        client_id: c.id,
        details: null,
      }))

    const normalizedFollowUps =
      ((recentFollowUps ?? []) as Array<{ id: string; client_id: string; created_at: string; created_by: string }>).map((f) => ({
        id: `follow_up_scheduled:${f.id}`,
        event_at: f.created_at,
        event_type: 'follow_up_scheduled',
        actor_id: f.created_by,
        client_id: f.client_id,
        details: null,
      }))

    const combined = [...normalizedActivity, ...normalizedClients, ...normalizedFollowUps]
      .sort((a, b) => (a.event_at > b.event_at ? -1 : 1))
      .slice(0, 50)

    const clientIds = Array.from(new Set(combined.map((x) => x.client_id)))
    const actorIds = Array.from(new Set(combined.map((x) => x.actor_id).filter(Boolean) as string[]))

    const [{ data: clientsForNames }, { data: profilesForNames }] = await Promise.all([
      clientIds.length ? sb.from('clients').select('id,name').in('id', clientIds) : Promise.resolve({ data: [] }),
      actorIds.length
        ? supabaseAdmin.from('profiles').select('id,full_name,email,avatar_url').in('id', actorIds)
        : Promise.resolve({ data: [] as ProfileRow[] }),
    ])

    const clientNameById = new Map((clientsForNames ?? []).map((c: { id: string; name: string }) => [c.id, c.name]))
    const actorById: Map<string, ProfileRow> = new Map((profilesForNames ?? []).map((p: ProfileRow) => [p.id, p]))

    const activity = combined.map((x) => {
      const actor = x.actor_id ? (actorById.get(x.actor_id) as ProfileRow | undefined) : undefined
      return {
        ...x,
        client_name: clientNameById.get(x.client_id) ?? null,
        actor_label: actor ? (actor.full_name ?? actor.email) : null,
        actor_avatar_url: actor?.avatar_url ?? null,
      }
    })

    let userPerformance: unknown = null
    if (scope === 'overall') {
      const { data: assignments, error: assignmentsErr } = await supabaseAdmin
        .from('client_assignments')
        .select('user_id,client_id,assigned_at')
      if (assignmentsErr) throw assignmentsErr

      const latestByClient = new Map<string, { user_id: string; assigned_at: string }>()
      for (const a of (assignments ?? []) as Array<{ user_id: string; client_id: string; assigned_at: string }>) {
        const prev = latestByClient.get(a.client_id)
        if (!prev || a.assigned_at > prev.assigned_at) latestByClient.set(a.client_id, { user_id: a.user_id, assigned_at: a.assigned_at })
      }

      const byUser = new Map<string, { assigned: number; confirmed: number; followupsDone7d: number }>()
      for (const [, v] of latestByClient.entries()) {
        const cur = byUser.get(v.user_id) ?? { assigned: 0, confirmed: 0, followupsDone7d: 0 }
        cur.assigned += 1
        byUser.set(v.user_id, cur)
      }

      const allClientIds = Array.from(latestByClient.keys())
      if (allClientIds.length) {
        const { data: confirmedClients, error: confErr } = await supabaseAdmin
          .from('clients')
          .select('id')
          .in('id', allClientIds)
          .eq('status', 'confirmed')
        if (confErr) throw confErr
        for (const c of (confirmedClients ?? []) as Array<{ id: string }>) {
          const assigned = latestByClient.get(c.id)
          if (!assigned) continue
          const cur = byUser.get(assigned.user_id)
          if (cur) cur.confirmed += 1
        }
      }

      const { data: doneFollowUps, error: doneErr } = await supabaseAdmin
        .from('follow_ups')
        .select('client_id')
        .eq('status', 'completed')
        .gte('completed_at', start.toISOString())
        .lt('completed_at', end.toISOString())
        .is('deleted_at', null)
      if (doneErr) throw doneErr
      for (const fu of (doneFollowUps ?? []) as Array<{ client_id: string }>) {
        const assigned = latestByClient.get(fu.client_id)
        if (!assigned) continue
        const cur = byUser.get(assigned.user_id)
        if (cur) cur.followupsDone7d += 1
      }

      const userIds = Array.from(byUser.keys())
      const { data: profs, error: profErr } = userIds.length
        ? await supabaseAdmin.from('profiles').select('id,full_name,email').in('id', userIds)
        : { data: [], error: null }
      if (profErr) throw profErr

      const labelById = new Map(
        (profs ?? []).map((p: { id: string; full_name: string | null; email: string }) => [p.id, p.full_name ?? p.email]),
      )

      userPerformance = userIds
        .map((id) => {
          const s = byUser.get(id)!
          return {
            user_id: id,
            label: String(labelById.get(id) ?? id).slice(0, 18),
            assigned_clients: s.assigned,
            confirmed_clients: s.confirmed,
            followups_completed_7d: s.followupsDone7d,
          }
        })
        .sort((a, b) => b.confirmed_clients - a.confirmed_clients)
        .slice(0, 8)
    }

    return json({
      rangeDays,
      scope,
      kpis: {
        new_clients_7d: totalNew,
        confirmed_transitions_7d: totalConfirmedTransitions,
        conversion_rate_percent: conversionRate,
        followups_scheduled_7d: totalFollowUpsScheduled,
        followups_completed_7d: totalFollowUpsCompleted,
        followup_completion_rate_percent: followUpCompletionRate,
        missed_followups_total: missedCount ?? 0,
      },
      series,
      userPerformance,
      activity,
    })
  } catch (err) {
    console.error('Unexpected error:', err)
    return json({ error: 'Internal server error', details: String(err) }, 500)
  }
})
