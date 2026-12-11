"use client";

import { createClient } from "@supabase/supabase-js";

// Cliente com poderes de administrador, usado nas telas do painel.
export const supabaseAdmin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
);
