import { LoginForm } from "./login-form";

export default function LoginPage() {
  return (
    <main className="auth-wrap">
      <section className="auth-card">
        <a className="brand" href="/">NIMA<span>.</span></a>
        <h1>أهلاً بعودتك</h1>
        <p>سجّل الدخول إلى حسابك للمتابعة.</p>
        <LoginForm />
      </section>
    </main>
  );
}
