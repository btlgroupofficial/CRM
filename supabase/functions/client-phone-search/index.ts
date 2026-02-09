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
  // keep digits and leading plus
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

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })

  try {
    const requester = await requireUser(req)
    if ('error' in requester) return json({ error: requester.error }, 401)

    const body = await req.json().catch(() => ({}))
    const rawPhone = String(body?.phone ?? '')
    const phone = normalizePhone(rawPhone)

    if (!phone || phone.replace(/\D/g, '').length < 6) {
      return json({ error: 'phone must be at least 6 digits' }, 400)
    }

    const supabaseAdmin = createClient(
      Deno.env.get('SUPABASE_URL') ?? '',
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
    )

    // Use a broad match to support stored formats (spaces/dashes), while still requiring user to know the phone.
    const { data, error } = await supabaseAdmin
      .from('clients')
      .select('id,name,email,phone,category,status,query_type,avatar_url,created_at')
      .ilike('phone', `%${phone.replace(/\+/g, '')}%`)
      .order('created_at', { ascending: false })
      .limit(25)

    if (error) throw error

    return json({ phone, clients: data ?? [] })
  } catch (err) {
    console.error('Unexpected error:', err)
    return json({ error: 'Internal server error', details: String(err) }, 500)
  }
})
