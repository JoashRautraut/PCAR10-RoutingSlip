const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const ALLOWED_STAFF_UNITS = new Set([
  "ORM",
  "TU",
  "AU",
  "FU",
  "Disbursing",
  "CPRO",
  "Bukidnon Satellite Office",
  "Camiguin Satellite Office",
  "Lanao del Norte",
  "Misamis Oriental",
  "Misamis Occidental",
  "2099",
  "BAC X",
]);

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function collapseWhitespace(value: unknown) {
  return String(value || "").trim().replace(/\s+/g, " ");
}

function normalizeName(value: string) {
  return collapseWhitespace(value).toLowerCase();
}

function splitFullName(fullName: string) {
  const parts = fullName.split(" ");
  const firstName = parts.shift() || fullName;
  const lastName = parts.join(" ");
  return { firstName, lastName };
}

async function sha256Hex(input: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function makeAuthPassword(syntheticEmail: string) {
  const seed = Deno.env.get("STAFF_AUTH_SEED") || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  return await sha256Hex(`staff-auth-v1:${seed}:${syntheticEmail}`);
}

function makeUniqueSyntheticEmail() {
  return `staff-${crypto.randomUUID().replace(/-/g, "")}@pca.local`;
}

function serviceHeaders() {
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!serviceRoleKey) throw new Error("SUPABASE_SERVICE_ROLE_KEY is not configured.");
  return {
    apikey: serviceRoleKey,
    Authorization: `Bearer ${serviceRoleKey}`,
    "Content-Type": "application/json",
  };
}

interface AdminProfile {
  email: string;
  first_name: string | null;
  last_name: string | null;
}

async function fetchActiveAdmins(supabaseUrl: string): Promise<AdminProfile[]> {
  const response = await fetch(
    `${supabaseUrl}/rest/v1/staff_profiles?role=eq.admin&unit_id=eq.ADMIN&is_active=eq.true&select=email,first_name,last_name`,
    { headers: serviceHeaders() },
  );
  if (!response.ok) throw new Error("Unable to verify Admin account.");
  return await response.json();
}

function findMatchingAdmin(admins: AdminProfile[], normalizedName: string) {
  return admins.find((profile) => {
    const profileName = normalizeName(
      [profile.first_name, profile.last_name].filter(Boolean).join(" "),
    );
    return profileName !== "" && profileName === normalizedName;
  });
}

async function adminUserFromRequest(req: Request, supabaseUrl: string) {
  const authorization = req.headers.get("Authorization");
  if (!authorization) throw new Error("Unauthorized.");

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

async function verifyUnitPin(supabaseUrl: string, unitId: string, pin: string): Promise<boolean> {
  const verifyResponse = await fetch(`${supabaseUrl}/rest/v1/rpc/staff_verify_unit_pin`, {
    method: "POST",
    headers: serviceHeaders(),
    body: JSON.stringify({ p_unit_id: unitId, p_pin: pin }),
  });
  if (!verifyResponse.ok) return false;
  return (await verifyResponse.json()) === true;
}

async function signInWithPassword(supabaseUrl: string, email: string, password: string) {
  const response = await fetch(`${supabaseUrl}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: {
      apikey: Deno.env.get("SUPABASE_ANON_KEY") || "",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ email, password }),
  });
  if (!response.ok) return null;
  const session = await response.json();
  return {
    access_token: session.access_token,
    refresh_token: session.refresh_token,
  };
}

async function upsertStaffProfileAndLoginAccount(
  supabaseUrl: string,
  params: {
    authUserId: string;
    fullName: string;
    normalizedName: string;
    firstName: string;
    lastName: string;
    unitId: string;
    syntheticEmail: string;
    upsertProfile: boolean;
  },
) {
  if (params.upsertProfile) {
    const profileResponse = await fetch(`${supabaseUrl}/rest/v1/staff_profiles`, {
      method: "POST",
      headers: { ...serviceHeaders(), Prefer: "resolution=merge-duplicates,return=minimal" },
      body: JSON.stringify({
        user_id: params.authUserId,
        email: params.syntheticEmail,
        first_name: params.firstName,
        last_name: params.lastName,
        unit_id: params.unitId,
        requested_unit_id: params.unitId,
        role: "staff",
        is_active: true,
      }),
    });
    if (!profileResponse.ok) {
      throw new Error("Auth account created but staff profile provisioning failed.");
    }
  }

  const accountResponse = await fetch(`${supabaseUrl}/rest/v1/staff_login_accounts`, {
    method: "POST",
    headers: {
      ...serviceHeaders(),
      Prefer: "resolution=merge-duplicates,return=minimal",
    },
    body: JSON.stringify({
      user_id: params.authUserId,
      full_name: params.fullName,
      normalized_name: params.normalizedName,
      unit_id: params.unitId,
      synthetic_email: params.syntheticEmail,
      password_salt: "unit-pin",
      password_hash: "unit-pin",
      is_active: true,
      updated_at: new Date().toISOString(),
    }),
  });
  if (!accountResponse.ok) {
    throw new Error("Could not save the staff login account.");
  }

  await fetch(
    `${supabaseUrl}/rest/v1/staff_login_requests?normalized_name=eq.${encodeURIComponent(params.normalizedName)}&unit_id=eq.${encodeURIComponent(params.unitId)}&status=eq.pending`,
    {
      method: "PATCH",
      headers: { ...serviceHeaders(), Prefer: "return=minimal" },
      body: JSON.stringify({ status: "approved", updated_at: new Date().toISOString() }),
    },
  );
}

async function createProvisionedAuthUser(
  supabaseUrl: string,
  params: {
    syntheticEmail: string;
    authPassword: string;
    firstName: string;
    lastName: string;
    unitId: string;
  },
): Promise<string> {
  const createResponse = await fetch(`${supabaseUrl}/auth/v1/admin/users`, {
    method: "POST",
    headers: serviceHeaders(),
    body: JSON.stringify({
      email: params.syntheticEmail,
      password: params.authPassword,
      email_confirm: true,
      user_metadata: {
        first_name: params.firstName,
        last_name: params.lastName,
        requested_unit_id: params.unitId,
        staff_login_provisioned: true,
      },
    }),
  });
  if (!createResponse.ok) {
    const errorBody = await createResponse.json();
    throw new Error(errorBody.msg || errorBody.message || "Could not create staff Auth account.");
  }
  const created = await createResponse.json();
  return created.id;
}

async function deleteAuthUserBestEffort(supabaseUrl: string, userId: string) {
  try {
    await fetch(`${supabaseUrl}/auth/v1/admin/users/${encodeURIComponent(userId)}`, {
      method: "DELETE",
      headers: serviceHeaders(),
    });
  } catch {
    // Best-effort cleanup to avoid leaving an orphan Auth user.
  }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  if (!supabaseUrl) return json({ error: "Supabase is not configured." }, 500);

  try {
    const body = await req.json();
    const action = body.action;

    if (action === "staff-register") {
      const fullName = collapseWhitespace(body.full_name);
      const unitId = String(body.unit_id || "").trim();
      if (fullName.length < 3) throw new Error("Enter your full name.");
      if (!ALLOWED_STAFF_UNITS.has(unitId)) throw new Error("Choose a valid unit or province.");

      const normalizedName = normalizeName(fullName);
      const admins = await fetchActiveAdmins(supabaseUrl);
      if (normalizedName === "admin user" || findMatchingAdmin(admins, normalizedName)) {
        throw new Error("This name is reserved for an Admin account.");
      }

      const existingResponse = await fetch(
        `${supabaseUrl}/rest/v1/staff_login_accounts?normalized_name=eq.${encodeURIComponent(normalizedName)}&select=id&limit=1`,
        { headers: serviceHeaders() },
      );
      if (!existingResponse.ok) throw new Error("Could not check existing accounts.");
      const existingRows = await existingResponse.json();
      if (existingRows[0]?.id) {
        throw new Error("This full name is already registered. Use a unique full name or sign in instead.");
      }

      const { firstName, lastName } = splitFullName(fullName);
      const syntheticEmail = makeUniqueSyntheticEmail();
      const authPassword = await makeAuthPassword(syntheticEmail);

      const authUserId = await createProvisionedAuthUser(supabaseUrl, {
        syntheticEmail,
        authPassword,
        firstName,
        lastName,
        unitId,
      });

      try {
        await upsertStaffProfileAndLoginAccount(supabaseUrl, {
          authUserId,
          fullName,
          normalizedName,
          firstName,
          lastName,
          unitId,
          syntheticEmail,
          upsertProfile: true,
        });
      } catch (err) {
        await deleteAuthUserBestEffort(supabaseUrl, authUserId);
        throw err;
      }

      return json({ ok: true, full_name: fullName, unit_id: unitId });
    }

    if (action === "register-request") {
      const fullName = collapseWhitespace(body.full_name);
      const unitId = String(body.unit_id || "").trim();
      if (fullName.length < 3) throw new Error("Enter the registered full name.");
      if (!ALLOWED_STAFF_UNITS.has(unitId)) throw new Error("Choose a valid unit or province.");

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
      await adminUserFromRequest(req, supabaseUrl);
      const fullName = collapseWhitespace(body.full_name);
      const unitId = String(body.unit_id || "").trim();
      if (fullName.length < 3) throw new Error("Enter the staff full name.");
      if (!ALLOWED_STAFF_UNITS.has(unitId)) throw new Error("Choose a valid unit or province.");

      const normalizedName = normalizeName(fullName);
      const { firstName, lastName } = splitFullName(fullName);

      const existingAccountResponse = await fetch(
        `${supabaseUrl}/rest/v1/staff_login_accounts?normalized_name=eq.${encodeURIComponent(normalizedName)}&select=user_id,synthetic_email&limit=1`,
        { headers: serviceHeaders() },
      );
      const existingAccounts = existingAccountResponse.ok ? await existingAccountResponse.json() : [];
      const existingUserId = existingAccounts[0]?.user_id || "";
      const syntheticEmail = existingAccounts[0]?.synthetic_email || makeUniqueSyntheticEmail();
      const authPassword = await makeAuthPassword(syntheticEmail);

      const authUserId = existingUserId || await createProvisionedAuthUser(supabaseUrl, {
        syntheticEmail,
        authPassword,
        firstName,
        lastName,
        unitId,
      });

      try {
        await upsertStaffProfileAndLoginAccount(supabaseUrl, {
          authUserId,
          fullName,
          normalizedName,
          firstName,
          lastName,
          unitId,
          syntheticEmail,
          upsertProfile: !existingUserId,
        });
      } catch (err) {
        if (!existingUserId) {
          await deleteAuthUserBestEffort(supabaseUrl, authUserId);
        }
        throw err;
      }

      return json({ ok: true, full_name: fullName, unit_id: unitId });
    }

    if (action === "staff-login") {
      const fullName = collapseWhitespace(body.full_name);
      const password = String(body.password || "");
      if (!fullName || !password) {
        throw new Error("Enter your registered full name and 4-digit unit PIN.");
      }

      const normalizedName = normalizeName(fullName);
      const admins = await fetchActiveAdmins(supabaseUrl);
      const adminProfile = findMatchingAdmin(admins, normalizedName);
      if (adminProfile) {
        const authPassword = await sha256Hex(
          `pca-r10-unit-pin-v1:${String(adminProfile.email).trim().toLowerCase()}:${password}`,
        );
        const session = await signInWithPassword(supabaseUrl, adminProfile.email, authPassword);
        if (!session) throw new Error("Name or unit PIN is incorrect.");
        return json({ ok: true, ...session });
      }

      const accountResponse = await fetch(
        `${supabaseUrl}/rest/v1/staff_login_accounts?normalized_name=eq.${encodeURIComponent(normalizedName)}&is_active=eq.true&select=*&limit=1`,
        { headers: serviceHeaders() },
      );
      if (!accountResponse.ok) throw new Error("Unable to verify staff account.");
      const accounts = await accountResponse.json();
      const account = accounts[0];
      if (!account) throw new Error("Name or unit PIN is incorrect.");

      const profileResponse = await fetch(
        `${supabaseUrl}/rest/v1/staff_profiles?user_id=eq.${encodeURIComponent(account.user_id)}&select=unit_id,is_active&limit=1`,
        { headers: serviceHeaders() },
      );
      const profiles = profileResponse.ok ? await profileResponse.json() : [];
      const profile = profiles[0];
      if (!profile?.is_active) {
        throw new Error("This account is disabled or removed. Contact the Admin.");
      }

      const effectiveUnitId = String(profile.unit_id || account.unit_id || "").trim();
      if (!effectiveUnitId) {
        throw new Error("No unit is assigned to this account. Contact the Admin.");
      }

      const pinValid = await verifyUnitPin(supabaseUrl, effectiveUnitId, password);
      if (!pinValid) {
        throw new Error("Name or unit PIN is incorrect.");
      }

      const authPassword = await makeAuthPassword(account.synthetic_email);
      const session = await signInWithPassword(supabaseUrl, account.synthetic_email, authPassword);
      if (!session) throw new Error("The staff account is not available.");
      return json({ ok: true, ...session });
    }

    throw new Error("Unknown action.");
  } catch (error) {
    return json({ error: error instanceof Error ? error.message : "Request failed." }, 400);
  }
});
