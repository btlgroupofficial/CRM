 import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.39.3'
 
 const corsHeaders = {
   'Access-Control-Allow-Origin': '*',
   'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
 }
 
 Deno.serve(async (req) => {
   if (req.method === 'OPTIONS') {
     return new Response('ok', { headers: corsHeaders })
   }
 
   try {
     const supabaseClient = createClient(
       Deno.env.get('SUPABASE_URL') ?? '',
       Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
     )
 
     // Check if any super_admin exists
     const { data: existingAdmins, error: checkError } = await supabaseClient
       .from('user_roles')
       .select('id')
       .eq('role', 'super_admin')
       .limit(1)
 
     if (checkError) {
       console.error('Error checking for super admin:', checkError)
       return new Response(
         JSON.stringify({ error: 'Failed to check admin status', details: checkError.message }),
         { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
       )
     }
 
     if (existingAdmins && existingAdmins.length > 0) {
       return new Response(
         JSON.stringify({ message: 'Super admin already exists', isSuperAdmin: false }),
         { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
       )
     }
 
     // Get the user_id from the request
     const authHeader = req.headers.get('Authorization')
     if (!authHeader?.startsWith('Bearer ')) {
       return new Response(
         JSON.stringify({ error: 'Missing authorization header' }),
         { status: 401, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
       )
     }
 
     const token = authHeader.replace('Bearer ', '')
     const { data: userData, error: userError } = await supabaseClient.auth.getUser(token)
 
     if (userError || !userData.user) {
       console.error('User verification failed:', userError)
       return new Response(
         JSON.stringify({ error: 'Invalid user token' }),
         { status: 401, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
       )
     }
 
     const userId = userData.user.id
 
     // Make this user super_admin
     const { error: roleError } = await supabaseClient
       .from('user_roles')
       .insert({ user_id: userId, role: 'super_admin' })
 
     if (roleError) {
       console.error('Error creating super admin:', roleError)
       return new Response(
         JSON.stringify({ error: 'Failed to create super admin', details: roleError.message }),
         { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
       )
     }
 
     // Create profile for this user
     const { error: profileError } = await supabaseClient
       .from('profiles')
       .insert({
         id: userId,
         email: userData.user.email || '',
         full_name: userData.user.user_metadata?.full_name || null,
       })
 
     if (profileError) {
       console.warn('Profile creation warning:', profileError)
     }
 
     console.log(`Super admin created for user ${userId}`)
     return new Response(
       JSON.stringify({ message: 'Super admin created successfully', isSuperAdmin: true }),
       { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
     )
   } catch (err) {
     console.error('Unexpected error:', err)
     return new Response(
       JSON.stringify({ error: 'Internal server error', details: String(err) }),
       { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
     )
   }
 })