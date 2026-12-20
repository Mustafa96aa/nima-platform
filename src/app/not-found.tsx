import Link from "next/link";

export default function NotFound() {
  return <main className="auth-wrap"><section className="auth-card">
    <h1>الصفحة غير موجودة</h1><p>الرابط الذي فتحته غير متاح.</p><Link className="primary" href="/">العودة للرئيسية</Link>
  </section></main>;
}
