import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.93.3'
import JSZip from 'https://esm.sh/jszip@3.10.1'
import * as XLSX from 'https://esm.sh/xlsx@0.18.5'
import { PDFDocument, StandardFonts, rgb } from 'https://esm.sh/pdf-lib@1.17.1'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

type AppRole = 'super_admin' | 'admin' | 'manager' | 'staff' | 'viewer'
type ExportFormat = 'csv' | 'xlsx' | 'pdf' | 'zip'

function isRole(role: unknown): role is AppRole {
  return role === 'super_admin' || role === 'admin' || role === 'manager' || role === 'staff' || role === 'viewer'
}

function canExportAll(role: AppRole) {
  return role === 'super_admin' || role === 'admin' || role === 'manager'
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })
}

function toBase64(bytes: Uint8Array) {
  // Chunk to avoid call stack limits.
  let binary = ''
  const chunkSize = 0x8000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize))
  }
  return btoa(binary)
}

function csvEscape(v: unknown) {
  const s = v === null || v === undefined ? '' : String(v)
  if (/[\n\r,\"]/g.test(s)) return `"${s.replaceAll('"', '""')}"`
  return s
}

function toYYYYMMDD() {
  return new Date().toISOString().slice(0, 10)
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
    requesterId: claimsData.claims.sub,
    supabaseAuth,
  }
}

async function getUserRole(supabaseAdmin: any, userId: string): Promise<AppRole | null> {
  const { data, error } = await supabaseAdmin.rpc('get_user_role' as any, { _user_id: userId } as any)
  if (error) return null
  if (!isRole(data)) return null
  return data
}

type ClientRow = {
  id: string
  name: string
  phone: string | null
  email: string | null
  division: string | null
  district: string | null
  upozilla: string | null
  address: string | null
  category: string | null
  status: string | null
  query_type: string | null
  created_at: string
  created_by: string
}

async function fetchAllClients(
  sb: any,
  filters: { categories?: string[]; status?: string | null },
) {
  const pageSize = 1000
  let from = 0
  const out: ClientRow[] = []
  while (true) {
    let q = sb
      .from('clients')
      .select('id,name,phone,email,division,district,upozilla,address,category,status,query_type,created_at,created_by')
      .order('created_at', { ascending: false })
      .range(from, from + pageSize - 1)

    if (filters?.categories?.length) q = q.in('category', filters.categories)
    if (filters?.status && filters.status !== 'all') q = q.eq('status', filters.status)

    const { data, error } = await q
    if (error) throw error
    const batch = (data ?? []) as ClientRow[]
    out.push(...batch)
    if (batch.length < pageSize) break
    from += pageSize
  }
  return out
}

async function buildPdf(rows: Record<string, unknown>[], title: string) {
  const pdfDoc = await PDFDocument.create()
  let page = pdfDoc.addPage([595.28, 841.89])
  const font = await pdfDoc.embedFont(StandardFonts.Helvetica)
  const fontBold = await pdfDoc.embedFont(StandardFonts.HelveticaBold)

  const margin = 40
  let y = 800
  const lineH = 12

  page.drawText(title, { x: margin, y, size: 14, font: fontBold, color: rgb(0.2, 0.2, 0.2) })
  y -= 22

  const keys = Object.keys(rows[0] ?? {})
  page.drawText(keys.join(' | '), { x: margin, y, size: 9, font: fontBold, color: rgb(0.25, 0.25, 0.25) })
  y -= 14

  for (const r of rows) {
    const line = keys.map((k) => String(r[k] ?? '')).join(' | ')
    if (y < margin + 40) {
      page = pdfDoc.addPage([595.28, 841.89])
      y = 800
    }
    const maxChars = 110
    for (let i = 0; i < line.length; i += maxChars) {
      const chunk = line.slice(i, i + maxChars)
      if (y < margin + 40) {
        page = pdfDoc.addPage([595.28, 841.89])
        y = 800
      }
      page.drawText(chunk, { x: margin, y, size: 8, font, color: rgb(0.1, 0.1, 0.1) })
      y -= lineH
    }
  }

  return await pdfDoc.save()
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

    const role = await getUserRole(supabaseAdmin, requester.requesterId)
    if (!role) return json({ error: 'Unable to determine user role' }, 403)

    const body = await req.json().catch(() => ({}))
    const format: ExportFormat = body?.format
    if (!format || !['csv', 'xlsx', 'pdf', 'zip'].includes(format)) return json({ error: 'Invalid format' }, 400)

    const categories: string[] = Array.isArray(body?.filters?.categories) ? body.filters.categories : []
    const status: string | null = typeof body?.filters?.status === 'string' ? body.filters.status : 'all'

    const sb: any = canExportAll(role) ? supabaseAdmin : requester.supabaseAuth
    const clients = await fetchAllClients(sb, { categories, status })

    const clientIds = clients.map((c) => c.id)

    const [tagRowsRes, assignmentRowsRes, followUpRowsRes] = await Promise.all([
      clientIds.length
        ? supabaseAdmin.from('client_tags').select('client_id, tags(name)').in('client_id', clientIds)
        : Promise.resolve({ data: [], error: null }),
      clientIds.length
        ? supabaseAdmin.from('client_assignments').select('client_id,user_id,assigned_at').in('client_id', clientIds)
        : Promise.resolve({ data: [], error: null }),
      clientIds.length
        ? supabaseAdmin
            .from('follow_ups')
            .select('client_id,scheduled_at,status,deleted_at')
            .in('client_id', clientIds)
            .is('deleted_at', null)
            .order('scheduled_at', { ascending: false })
        : Promise.resolve({ data: [], error: null }),
    ])

    if (tagRowsRes.error) throw tagRowsRes.error
    if (assignmentRowsRes.error) throw assignmentRowsRes.error
    if (followUpRowsRes.error) throw followUpRowsRes.error

    const tagsByClient = new Map<string, string[]>()
    for (const r of (tagRowsRes.data ?? []) as Array<{ client_id: string; tags: { name: string } | null }>) {
      const list = tagsByClient.get(r.client_id) ?? []
      if (r.tags?.name) list.push(r.tags.name)
      tagsByClient.set(r.client_id, list)
    }

    const latestAssignmentByClient = new Map<string, { user_id: string; assigned_at: string }>()
    for (const a of (assignmentRowsRes.data ?? []) as Array<{ client_id: string; user_id: string; assigned_at: string }>) {
      const prev = latestAssignmentByClient.get(a.client_id)
      if (!prev || a.assigned_at > prev.assigned_at) latestAssignmentByClient.set(a.client_id, { user_id: a.user_id, assigned_at: a.assigned_at })
    }
    const assigneeIds = Array.from(new Set(Array.from(latestAssignmentByClient.values()).map((x) => x.user_id)))
    const { data: assignees, error: assigneesErr } = assigneeIds.length
      ? await supabaseAdmin.from('profiles').select('id,full_name,email').in('id', assigneeIds)
      : { data: [], error: null }
    if (assigneesErr) throw assigneesErr
    const assigneeLabelById = new Map(
      (assignees ?? []).map((p: { id: string; full_name: string | null; email: string }) => [p.id, p.full_name ?? p.email]),
    )

    const latestFollowByClient = new Map<string, { scheduled_at: string; status: string }>()
    for (const f of (followUpRowsRes.data ?? []) as Array<{ client_id: string; scheduled_at: string; status: string }>) {
      if (!latestFollowByClient.has(f.client_id)) latestFollowByClient.set(f.client_id, { scheduled_at: f.scheduled_at, status: f.status })
    }

    const rows = clients.map((c) => {
      const ass = latestAssignmentByClient.get(c.id)
      const fu = latestFollowByClient.get(c.id)
      return {
        name: c.name,
        phone: c.phone ?? '',
        email: c.email ?? '',
        division: c.division ?? '',
        district: c.district ?? '',
        upozilla: c.upozilla ?? '',
        address: c.address ?? '',
        category: c.category ?? '',
        status: c.status ?? '',
        query_type: c.query_type ?? '',
        created_at: c.created_at,
        assigned_to: ass ? String(assigneeLabelById.get(ass.user_id) ?? ass.user_id) : '',
        latest_followup_at: fu?.scheduled_at ?? '',
        latest_followup_status: fu?.status ?? '',
        tags: (tagsByClient.get(c.id) ?? []).join(', '),
      }
    })

    const date = toYYYYMMDD()
    const baseName = `clients_${date}`

    const buildCsv = () => {
      const keys = Object.keys(rows[0] ?? {})
      const lines = [keys.join(',')]
      for (const r of rows) lines.push(keys.map((k) => csvEscape((r as Record<string, unknown>)[k])).join(','))
      return lines.join('\n')
    }

    const buildXlsx = (): Uint8Array => {
      const wb = XLSX.utils.book_new()
      const ws = XLSX.utils.json_to_sheet(rows)
      XLSX.utils.book_append_sheet(wb, ws, 'Clients')
      const out = XLSX.write(wb, { type: 'array', bookType: 'xlsx' })
      return new Uint8Array(out)
    }

    const buildPdfBytes = async () => new Uint8Array(await buildPdf(rows as unknown as Record<string, unknown>[], 'Clients export'))

    const respondFile = (filename: string, contentType: string, bytes: Uint8Array) => {
      return json({ filename, contentType, base64: toBase64(bytes) })
    }

    if (format === 'csv') {
      const csv = buildCsv()
      const bytes = new TextEncoder().encode(csv)
      return respondFile(`${baseName}.csv`, 'text/csv; charset=utf-8', bytes)
    }

    if (format === 'xlsx') {
      const bytes = buildXlsx()
      return respondFile(
        `${baseName}.xlsx`,
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        bytes,
      )
    }

    if (format === 'pdf') {
      const bytes = await buildPdfBytes()
      return respondFile(`${baseName}.pdf`, 'application/pdf', bytes)
    }

    const zip = new JSZip()
    zip.file(`${baseName}.csv`, buildCsv())
    zip.file(`${baseName}.xlsx`, buildXlsx())
    zip.file(`${baseName}.pdf`, await buildPdfBytes())
    const zipped = await zip.generateAsync({ type: 'uint8array' })

    return respondFile(`${baseName}.zip`, 'application/zip', zipped)
  } catch (err) {
    console.error('Unexpected error:', err)
    return json({ error: 'Internal server error', details: String(err) }, 500)
  }
})
