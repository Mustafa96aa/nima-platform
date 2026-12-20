import Link from "next/link";

export default function HomePage() {
  return (
    <main className="shell">
      <nav className="nav">
        <Link className="brand" href="/">NIMA<span>.</span></Link>
        <Link className="nav-link" href="/login">تسجيل الدخول</Link>
      </nav>

      <section className="hero">
        <p className="eyebrow">GROW SMARTER.</p>
        <h1>خلّي ولاء زبائنك<br /><span>ينمو معك.</span></h1>
        <p className="intro">
          منصة بطاقات ولاء رقمية تساعد المحلات على بناء علاقات أقوى مع زبائنها،
          وإدارة الفروع وبرامج المكافآت من مكان واحد.
        </p>
        <div className="actions">
          <Link className="primary" href="/login">ابدأ الآن</Link>
          <a className="secondary" href="#how">اكتشف NIMA</a>
        </div>
      </section>

      <section id="how" className="features">
        <article><span>01</span><h2>بطاقة واحدة</h2><p>تجربة ولاء رقمية موحدة لزبائن المحل.</p></article>
        <article><span>02</span><h2>كل فروعك</h2><p>إدارة مركزية للفروع والموظفين والبرنامج.</p></article>
        <article><span>03</span><h2>نمو أوضح</h2><p>أساس يساعدك على فهم تفاعل الزبائن ومكافأتهم.</p></article>
      </section>
      <footer>© {new Date().getFullYear()} NIMA · GROW SMARTER.</footer>
    </main>
  );
}
