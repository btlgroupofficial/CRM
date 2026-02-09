import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.93.3'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

type AppRole = 'super_admin' | 'admin' | 'manager' | 'staff' | 'viewer'

function isAllowedViewer(role: unknown): role is AppRole {
  return role === 'super_admin' || role === 'admin' || role === 'manager'
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })

  try {
    const authHeader = req.headers.get('Authorization')
    if (!authHeader?.startsWith('Bearer ')) {
      return json({ error: 'Missing authorization header' }, 401)
    }

    const supabaseAuth = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_ANON_KEY') ?? '',
      { global: { headers: { Authorization: authHeader } } },
    )

    const token = authHeader.replace('Bearer ', '')
    const { data: claimsData, error: claimsError } = await supabaseAuth.auth.getClaims(token)
    if (claimsError || !claimsData?.claims?.sub) {
      console.error('JWT claims verification failed:', claimsError)
      return json({ error: 'Unauthorized' }, 401)
    }

    const requesterId = claimsData.claims.sub

    const supabaseAdmin = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
    )

    const { data: requesterRole, error: requesterRoleError } = await supabaseAdmin.rpc('get_user_role', {
      _user_id: requesterId,
    })

    if (requesterRoleError || !isAllowedViewer(requesterRole)) {
      return json({ error: 'Only admins and managers can view user dashboards' }, 403)
    }

    const body = await req.json().catch(() => ({}))
    const userId: string | undefined = body?.userId
    if (!userId) return json({ error: 'userId is required' }, 400)

    const [{ data: profile, error: profileError }, { data: targetRole, error: targetRoleError }] = await Promise.all([
      supabaseAdmin
        .from('profiles')
        .select('id,email,full_name,designation,phone,created_at,avatar_url,updated_at')
        .eq('id', userId)
        .maybeSingle(),
      supabaseAdmin.rpc('get_user_role', { _user_id: userId }),
    ])
    if (profileError) throw profileError
    if (targetRoleError) throw targetRoleError

    const { data: assignments, error: assignmentsError } = await supabaseAdmin
      .from('client_assignments')
      .select('client_id')
      .eq('user_id', userId)

    if (assignmentsError) throw assignmentsError

    const clientIds = Array.from(new Set((assignments ?? []).map((a) => a.client_id)))
    const totalAssignedClients = clientIds.length

    if (!clientIds.length) {
      return json({
        user: {
          ...profile,
          role: targetRole ?? null,
        },
        stats: {
          total_assigned_clients: 0,
          confirmed_clients: 0,
          followups_done: 0,
          followups_pending: 0,
          progress_percent: 0,
        },
      })
    }

    const [
      { count: confirmedClients, error: confirmedError },
      { count: followupsDone, error: doneError },
      { count: followupsPending, error: pendingError },
    ] = await Promise.all([
      supabaseAdmin
        .from('clients')
        .select('id', { head: true, count: 'exact' })
        .in('id', clientIds)
        .eq('status', 'confirmed'),
      supabaseAdmin
        .from('follow_ups')
        .select('id', { head: true, count: 'exact' })
        .in('client_id', clientIds)
        .eq('status', 'completed')
        .is('deleted_at', null),
      supabaseAdmin
        .from('follow_ups')
        .select('id', { head: true, count: 'exact' })
        .in('client_id', clientIds)
        .eq('status', 'pending')
        .is('deleted_at', null),
    ])

    if (confirmedError) throw confirmedError
    if (doneError) throw doneError
    if (pendingError) throw pendingError

    const confirmed = confirmedClients ?? 0
    const progressPercent = totalAssignedClients > 0 ? Math.round((confirmed / totalAssignedClients) * 100) : 0

    return json({
      user: {
        ...profile,
        role: targetRole ?? null,
      },
      stats: {
        total_assigned_clients: totalAssignedClients,
        confirmed_clients: confirmed,
        followups_done: followupsDone ?? 0,
        followups_pending: followupsPending ?? 0,
        progress_percent: progressPercent,
      },
    })
  } catch (err) {
    console.error('Unexpected error:', err)
    return json({ error: 'Internal server error', details: String(err) }, 500)
  }
})
