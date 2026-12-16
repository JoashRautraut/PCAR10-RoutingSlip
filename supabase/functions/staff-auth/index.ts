const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function normalizeName(value: string) {
  return value.trim().replace(/\s+/g, " ").toLowerCase();
}

async function pbkdf2(password: string, saltBase64: string) {
  const saltBytes = Uint8Array.from(atob(saltBase64), (character) => character.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: 120_000, hash: "SHA-256" },
    key,
    256,
  );
  return btoa(String.fromCharCode(...new Uint8Array(bits)));
}

async function makeSalt() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...bytes));
}

async function makeAuthPassword(syntheticEmail: string) {
  const seed = Deno.env.get("STAFF_AUTH_SEED") || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`staff-auth-v1:${seed}:${syntheticEmail}`),
  );
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function serviceHeaders() {
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!serviceRoleKey) throw new Error("SUPABASE_SERVICE_ROLE_KEY is not configured.");
  return { apikey: serviceRoleKey, Authorization: `Bearer ${serviceRoleKey}`, "Content-Type": "application/json" };
}

async function adminUserFromRequest(req: Request) {
  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const authorization = req.headers.get("Authorization");
  if (!supabaseUrl || !authorization) throw new Error("Unauthorized.");

  const userResponse = await fetch(`${supabaseUrl}/auth/v1/user`, {
    headers: { apikey: Deno.env.get("SUPABASE_ANON_KEY") || "", Authorization: authorization },
  });
  if (!userResponse.ok) throw new Error("Unauthorized.");
  const authUser = await userResponse.json();

  const profileResponse = await fetch(
    `${supabaseUrl}/rest/v1/staff_profiles?user_id=eq.${authUser.id}&select=role,unit_id,is_active&limit=1`,
    { headers: serviceHeaders() },
  );
  if (!profileResponse.ok) throw new Error("Could not verify Admin account.");
  const profiles = await profileResponse.json();
  const profile = profiles[0];
  if (!profile || profile.role !== "admin" || profile.unit_id !== "ADMIN" || !profile.is_active) {
    throw new Error("Only an active Admin can perform this action.");
  }
  return authUser;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  if (!supabaseUrl) return json({ error: "Supabase is not configured." }, 500);

  try {
    const body = await req.json();
    const action = body.action;

    if (action === "register-request") {
      const fullName = String(body.full_name || "").trim().replace(/\s+/g, " ");
      const unitId = String(body.unit_id || "").trim();
      if (fullName.length < 3) throw new Error("Enter the registered full name.");
      if (!unitId) throw new Error("Choose a unit.");

      const normalizedName = normalizeName(fullName);
      const response = await fetch(`${supabaseUrl}/rest/v1/staff_login_requests`, {
        method: "POST",
        headers: { ...serviceHeaders(), Prefer: "return=minimal" },
        body: JSON.stringify({ full_name: fullName, normalized_name: normalizedName, unit_id: unitId }),
      });
      if (!response.ok) throw new Error("A registration request for this name and unit already exists.");
      return json({ ok: true });
    }

    if (action === "admin-provision") {
      await adminUserFromRequest(req);
      const fullName = String(body.full_name || "").trim().replace(/\s+/g, " ");
      const unitId = String(body.unit_id || "").trim();
      const password = String(body.password || "");
      if (fullName.length < 3) throw new Error("Enter the staff full name.");
      if (!unitId) throw new Error("Choose a unit.");
      if (!/^[0-9]{4}$/.test(password)) throw new Error("The unit password must be exactly 4 digits.");

      const normalizedName = normalizeName(fullName);
      const nameParts = fullName.split(" ");
      const firstName = nameParts.shift() || fullName;
      const lastName = nameParts.join(" ");
      const hash = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(`${normalizedName}|${unitId}`),
      );
      const syntheticEmail = `staff-${Array.from(new Uint8Array(hash)).map((byte) => byte.toString(16).padStart(2, "0")).join("").slice(0, 32)}@pca.local`;
      const authPassword = await makeAuthPassword(syntheticEmail);

      let authUserId = "";
      const existingAccountResponse = await fetch(
        `${supabaseUrl}/rest/v1/staff_login_accounts?synthetic_email=eq.${encodeURIComponent(syntheticEmail)}&select=user_id&limit=1`,
        { headers: serviceHeaders() },
      );
      const existingAccounts = await existingAccountResponse.json();

      if (existingAccounts[0]?.user_id) {
        authUserId = existingAccounts[0].user_id;
      } else {
        const createResponse = await fetch(`${supabaseUrl}/auth/v1/admin/users`, {
          method: "POST",
          headers: serviceHeaders(),
          body: JSON.stringify({
            email: syntheticEmail,
            password: authPassword,
            email_confirm: true,
            user_metadata: {
              first_name: firstName,
              last_name: lastName,
              requested_unit_id: unitId,
              staff_login_provisioned: true,
            },
          }),
        });
        if (!createResponse.ok) {
          const errorBody = await createResponse.json();
          throw new Error(errorBody.msg || errorBody.message || "Could not create staff Auth account.");
        }
        const created = await createResponse.json();
        authUserId = created.id;

        const profileResponse = await fetch(`${supabaseUrl}/rest/v1/staff_profiles`, {
          method: "POST",
          headers: { ...serviceHeaders(), Prefer: "resolution=merge-duplicates,return=minimal" },
          body: JSON.stringify({
            user_id: authUserId,
            email: syntheticEmail,
            first_name: firstName,
            last_name: lastName,
            unit_id: unitId,
            requested_unit_id: unitId,
            role: "staff",
            is_active: true,
          }),
        });
        if (!profileResponse.ok) throw new Error("Auth account created but staff profile provisioning failed.");
      }

      const passwordSalt = await makeSalt();
      const passwordHash = await pbkdf2(password, passwordSalt);
      const accountResponse = await fetch(`${supabaseUrl}/rest/v1/staff_login_accounts`, {
        method: "POST",
        headers: {
          ...serviceHeaders(),
          Prefer: "resolution=merge-duplicates,return=minimal",
        },
        body: JSON.stringify({
          user_id: authUserId,
          full_name: fullName,
          normalized_name: normalizedName,
          unit_id: unitId,
          synthetic_email: syntheticEmail,
          password_salt: passwordSalt,
          password_hash: passwordHash,
          is_active: true,
          updated_at: new Date().toISOString(),
        }),
      });
      if (!accountResponse.ok) throw new Error("Could not save the staff login account.");

      await fetch(
        `${supabaseUrl}/rest/v1/staff_login_requests?normalized_name=eq.${encodeURIComponent(normalizedName)}&unit_id=eq.${encodeURIComponent(unitId)}&status=eq.pending`,
        {
          method: "PATCH",
          headers: { ...serviceHeaders(), Prefer: "return=minimal" },
          body: JSON.stringify({ status: "approved", updated_at: new Date().toISOString() }),
        },
      );

      return json({ ok: true, full_name: fullName, unit_id: unitId });
    }

    if (action === "staff-login") {
      const fullName = String(body.full_name || "").trim().replace(/\s+/g, " ");
      const password = String(body.password || "");
      if (!fullName || !password) throw new Error("Enter name and password.");

      const normalizedName = normalizeName(fullName);
      if (normalizedName === "admin user") {
        const profileResponse = await fetch(
          `${supabaseUrl}/rest/v1/staff_profiles?role=eq.admin&unit_id=eq.ADMIN&is_active=eq.true&select=email,first_name,last_name&limit=1`,
          { headers: serviceHeaders() },
        );
        if (!profileResponse.ok) throw new Error("Unable to verify Admin account.");
        const profiles = await profileResponse.json();
        const profile = profiles[0];
        const profileName = normalizeName(
          [profile?.first_name, profile?.last_name].filter(Boolean).join(" "),
        );
        if (!profile || normalizedName !== profileName) {
          throw new Error("Name, unit, or password is incorrect.");
        }
        const input = `pca-r10-unit-pin-v1:${String(profile.email).trim().toLowerCase()}:${password}`;
        const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
        const authPassword = Array.from(new Uint8Array(digest), (byte) =>
          byte.toString(16).padStart(2, "0"),
        ).join("");
        const signInResponse = await fetch(`${supabaseUrl}/auth/v1/token?grant_type=password`, {
          method: "POST",
          headers: {
            apikey: Deno.env.get("SUPABASE_ANON_KEY") || "",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ email: profile.email, password: authPassword }),
        });
        if (!signInResponse.ok) throw new Error("Name, unit, or password is incorrect.");
        const session = await signInResponse.json();
        return json({
          ok: true,
          access_token: session.access_token,
          refresh_token: session.refresh_token,
        });
      }
      const accountResponse = await fetch(
        `${supabaseUrl}/rest/v1/staff_login_accounts?normalized_name=eq.${encodeURIComponent(normalizedName)}&is_active=eq.true&select=*&limit=1`,
        { headers: serviceHeaders() },
      );
      if (!accountResponse.ok) throw new Error("Unable to verify staff account.");
      const accounts = await accountResponse.json();
      const account = accounts[0];
      if (!account) throw new Error("Name, unit, or password is incorrect.");

      const passwordHash = await pbkdf2(password, account.password_salt);
      if (passwordHash !== account.password_hash) throw new Error("Name, unit, or password is incorrect.");

      const authPassword = await makeAuthPassword(account.synthetic_email);
      const signInResponse = await fetch(`${supabaseUrl}/auth/v1/token?grant_type=password`, {
        method: "POST",
        headers: {
          apikey: Deno.env.get("SUPABASE_ANON_KEY") || "",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email: account.synthetic_email, password: authPassword }),
      });
      if (!signInResponse.ok) throw new Error("The staff account is not available.");
      const session = await signInResponse.json();
      return json({ ok: true, access_token: session.access_token, refresh_token: session.refresh_token });
    }

    throw new Error("Unknown action.");
  } catch (error) {
    return json({ error: error instanceof Error ? error.message : "Request failed." }, 400);
  }
});
