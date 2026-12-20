import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function GET() {
  try {
    const supabase = await createClient();
    const { error } = await supabase.auth.getSession();
    if (error) {
      return NextResponse.json({ status: "degraded", service: "supabase-auth" }, { status: 503 });
    }
    return NextResponse.json({ status: "ok", service: "supabase-auth" });
  } catch {
    return NextResponse.json(
      { status: "not_configured", service: "supabase-auth" },
      { status: 503 },
    );
  }
}
