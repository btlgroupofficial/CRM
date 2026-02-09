import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.93.3'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })
}

function normalizePhone(input: string) {
  const trimmed = String(input ?? '').trim()
  if (!trimmed) return ''
  const hasPlus = trimmed.startsWith('+')
  const digits = trimmed.replace(/\D/g, '')
  return (hasPlus ? '+' : '') + digits
}

async function requireUser(req: Request) {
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

  return { requesterId: claimsData.claims.sub }
}

type ClientRow = {
  id: string
  name: string
  email: string | null
  phone: string | null
  status: string | null
  category: string | null
  query_type: string | null
  division: string | null
  district: string | null
  upozilla: string | null
  address: string | null
  notes: string | null
  avatar_url: string | null
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })

  try {
    const requester = await requireUser(req)
    if ('error' in requester) return json({ error: requester.error }, 401)

    const body = await req.json().catch(() => ({}))
    const clientId = String(body?.clientId ?? '')
    const rawPhone = String(body?.phone ?? '')
    const phone = normalizePhone(rawPhone)

    if (!clientId) return json({ error: 'clientId is required' }, 400)
    if (!phone || phone.replace(/\D/g, '').length < 6) {
      return json({ error: 'phone must be at least 6 digits' }, 400)
    }

    const supabaseAdmin: any = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
    )

    const { data: client, error: clientErr } = await supabaseAdmin
      .from('clients')
      .select('id,name,email,phone,status,category,query_type,division,district,upozilla,address,notes,avatar_url')
      .eq('id', clientId)
      .maybeSingle()

    if (clientErr) throw clientErr
    if (!client) return json({ error: 'Client not found' }, 404)

    // Verify phone match (normalized digits) to ensure the requester knows the phone.
    const clientPhoneNorm = normalizePhone(client.phone ?? '')
    const digitsNeedle = phone.replace(/\D/g, '')
    const digitsHay = clientPhoneNorm.replace(/\D/g, '')

    if (!digitsHay.includes(digitsNeedle)) {
      return json({ error: 'Forbidden' }, 403)
    }

    const [
      { data: tagsRows, error: tagsErr },
      { data: notes, error: notesErr },
      { data: followUps, error: followErr },
      { data: reschedules, error: resErr },
      { data: activity, error: actErr },
      { data: directAssignments, error: directErr },
      { data: teamAssignments, error: teamErr },
    ] = await Promise.all([
      supabaseAdmin.from('client_tags').select('id,tag_id,tags(id,name,color)').eq('client_id', clientId),
      supabaseAdmin
        .from('client_notes')
        .select('id,body,created_at,updated_at,author_id,pinned,edit_count')
        .eq('client_id', clientId)
        .order('pinned', { ascending: false })
        .order('created_at', { ascending: false })
        .limit(50),
      supabaseAdmin
        .from('follow_ups')
        .select('id,scheduled_at,status,notes,created_at,created_by,completed_at')
        .eq('client_id', clientId)
        .is('deleted_at', null)
        .order('scheduled_at', { ascending: false })
        .limit(50),
      supabaseAdmin
        .from('follow_up_reschedules')
        .select('id,created_at,old_scheduled_at,new_scheduled_at,reason,rescheduled_by')
        .eq('client_id', clientId)
        .order('created_at', { ascending: false })
        .limit(50),
      supabaseAdmin
        .from('client_activity')
        .select('id,event_type,event_at,actor_id,metadata,client_id')
        .eq('client_id', clientId)
        .order('event_at', { ascending: false })
        .limit(50),
      supabaseAdmin.from('client_assignments').select('user_id,assigned_at').eq('client_id', clientId),
      supabaseAdmin.from('client_team_assignments').select('team_id,assigned_at').eq('client_id', clientId),
    ])

    if (tagsErr) throw tagsErr
    if (notesErr) throw notesErr
    if (followErr) throw followErr
    if (resErr) throw resErr
    if (actErr) throw actErr
    if (directErr) throw directErr
    if (teamErr) throw teamErr

    const authorIds = Array.from(new Set((notes ?? []).map((n: any) => n.author_id)))
    const actorIds = Array.from(new Set((activity ?? []).map((a: any) => a.actor_id).filter(Boolean)))
    const reschedulerIds = Array.from(new Set((reschedules ?? []).map((r: any) => r.rescheduled_by)))

    const profileIds = Array.from(new Set([...authorIds, ...actorIds, ...reschedulerIds, ...(directAssignments ?? []).map((a: any) => a.user_id)]))

    const { data: profiles, error: profErr } = profileIds.length
      ? await supabaseAdmin.from('profiles').select('id,full_name,email,avatar_url').in('id', profileIds)
      : { data: [], error: null }
    if (profErr) throw profErr

    const profilesById = new Map((profiles ?? []).map((p: any) => [p.id, p]))

    return json({
      access: { mode: 'phone', phone },
      client: client as ClientRow,
      tags: (tagsRows ?? []).map((r: any) => ({
        id: r.id,
        tag_id: r.tag_id,
        tag: r.tags ? { id: r.tags.id, name: r.tags.name, color: r.tags.color } : null,
      })),
      notes: (notes ?? []).map((n: any) => ({
        ...n,
        author: profilesById.get(n.author_id) ?? null,
      })),
      followUps: followUps ?? [],
      reschedules: (reschedules ?? []).map((r: any) => ({
        ...r,
        actor: profilesById.get(r.rescheduled_by) ?? null,
      })),
      activity: (activity ?? []).map((a: any) => ({
        ...a,
        actor: a.actor_id ? profilesById.get(a.actor_id) ?? null : null,
      })),
      assignments: {
        direct: (directAssignments ?? []).map((a: any) => ({
          ...a,
          user: profilesById.get(a.user_id) ?? null,
        })),
        teams: teamAssignments ?? [],
      },
    })
  } catch (err) {
    console.error('Unexpected error:', err)
    return json({ error: 'Internal server error', details: String(err) }, 500)
  }
})
