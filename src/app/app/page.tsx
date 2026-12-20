import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

export default async function AppHomePage() {
  const supabase = await createClient();
  const { data: { user }, error } = await supabase.auth.getUser();
  if (error || !user) redirect("/login");

  return (
    <main className="shell">
      <nav className="nav"><a className="brand" href="/">NIMA<span>.</span></a><span>{user.email}</span></nav>
      <section className="hero">
        <p className="eyebrow">NIMA WORKSPACE</p>
        <h1>مرحباً بك.</h1>
        <p className="intro">تم تسجيل الدخول بنجاح. مساحة العمل الأساسية جاهزة للربط بوحدات المحلات والفروع وبرامج الولاء في الحزم التالية.</p>
      </section>
    </main>
  );
}
