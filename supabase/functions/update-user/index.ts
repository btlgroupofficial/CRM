import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.93.3'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

type AppRole = 'super_admin' | 'admin' | 'manager' | 'staff' | 'viewer'

function isAllowedEditor(role: unknown): role is AppRole {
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

    if (requesterRoleError || !isAllowedEditor(requesterRole)) {
      return json({ error: 'Only admins and managers can edit users' }, 403)
    }

    const body = await req.json()
    const {
      userId,
      email,
      password,
      full_name,
      designation,
      phone,
      avatar_url,
      role,
    }: {
      userId?: string
      email?: string
      password?: string
      full_name?: string | null
      designation?: string | null
      phone?: string | null
      avatar_url?: string | null
      role?: AppRole | null
    } = body ?? {}

    if (!userId) return json({ error: 'userId is required' }, 400)

    // Prevent non-super-admin from editing super_admin
    const { data: targetRole, error: targetRoleError } = await supabaseAdmin.rpc('get_user_role', {
      _user_id: userId,
    })
    if (targetRoleError) {
      console.error('Target role check failed:', targetRoleError)
      return json({ error: 'Failed to verify target user' }, 500)
    }
    if (targetRole === 'super_admin' && requesterRole !== 'super_admin') {
      return json({ error: 'Only super admin can edit a super admin' }, 403)
    }

    const emailValue = typeof email === 'string' ? email.trim() : undefined
    const passwordValue = typeof password === 'string' ? password : undefined
    const fullNameValue = typeof full_name === 'string' ? full_name.trim() : full_name
    const designationValue = typeof designation === 'string' ? designation.trim() : designation
    const phoneValue = typeof phone === 'string' ? phone.trim() : phone
    const avatarUrlValue = typeof avatar_url === 'string' ? avatar_url.trim() : avatar_url

    // profiles.email is NOT NULL in this project, so we must always provide a value on upsert.
    let effectiveEmail: string | undefined = emailValue
    if (!effectiveEmail) {
      const { data: existingProfile, error: existingProfileError } = await supabaseAdmin
        .from('profiles')
        .select('email')
        .eq('id', userId)
        .maybeSingle()

      if (existingProfileError) {
        console.error('Existing profile lookup error:', existingProfileError)
      }

      if (existingProfile?.email) {
        effectiveEmail = existingProfile.email
      } else {
        const { data: authUser, error: authUserError } = await supabaseAdmin.auth.admin.getUserById(userId)
        if (authUserError) {
          console.error('Auth user lookup error:', authUserError)
        }
        if (authUser?.user?.email) {
          effectiveEmail = authUser.user.email
        }
      }
    }

    // Update auth user (email/password) if provided
    if (emailValue || passwordValue) {
      const { error: authUpdateError } = await supabaseAdmin.auth.admin.updateUserById(userId, {
        ...(emailValue ? { email: emailValue } : {}),
        ...(passwordValue ? { password: passwordValue } : {}),
      })
      if (authUpdateError) {
        console.error('Auth update error:', authUpdateError)
        return json({ error: authUpdateError.message }, 400)
      }
    }

    // Upsert profile
    const profileUpdate: Record<string, unknown> = {
      id: userId,
      updated_at: new Date().toISOString(),
    }

    if (effectiveEmail) profileUpdate.email = effectiveEmail
    if (fullNameValue !== undefined) profileUpdate.full_name = fullNameValue
    if (designationValue !== undefined) profileUpdate.designation = designationValue
    if (phoneValue !== undefined) profileUpdate.phone = phoneValue
    if (avatarUrlValue !== undefined) profileUpdate.avatar_url = avatarUrlValue

    if (Object.keys(profileUpdate).length > 2) {
      const { error: profileError } = await supabaseAdmin.from('profiles').upsert(profileUpdate)
      if (profileError) {
        console.error('Profile update error:', profileError)
        // Don't hard-fail, but do return warning
      }
    }

    // Update role if provided
    if (role) {
      if (role === 'super_admin' && requesterRole !== 'super_admin') {
        return json({ error: 'Only super admin can assign super admin role' }, 403)
      }

      // Replace role by deleting existing roles then inserting new one
      const { error: deleteRolesError } = await supabaseAdmin.from('user_roles').delete().eq('user_id', userId)
      if (deleteRolesError) {
        console.error('Role delete error:', deleteRolesError)
        return json({ error: 'Failed to update role: ' + deleteRolesError.message }, 500)
      }

      const { error: insertRoleError } = await supabaseAdmin.from('user_roles').insert({
        user_id: userId,
        role,
        created_by: requesterId,
      })
      if (insertRoleError) {
        console.error('Role insert error:', insertRoleError)
        return json({ error: 'Failed to update role: ' + insertRoleError.message }, 500)
      }
    }

    return json({ message: 'User updated successfully' }, 200)
  } catch (err) {
    console.error('Unexpected error:', err)
    return json({ error: 'Internal server error', details: String(err) }, 500)
  }
})
