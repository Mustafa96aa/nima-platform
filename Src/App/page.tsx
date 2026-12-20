const highlights = [
  {
    number: "01",
    title: "One loyalty experience",
    description: "Bring stamps, points, and rewards together in one clear experience."
  },
  {
    number: "02",
    title: "Built for every branch",
    description: "Manage your branches and teams from one connected workspace."
  },
  {
    number: "03",
    title: "A smarter relationship",
    description: "Give customers a simple digital card they can keep close."
  }
];

export default function HomePage() {
  return (
    <main className="nima-atmosphere min-h-screen overflow-hidden">
      <nav className="nav-shell">
        <a className="nima-logo" href="/" aria-label="NIMA home">NIMA</a>
        <span className="nav-note">DIGITAL LOYALTY PLATFORM</span>
      </nav>

      <section className="hero">
        <div className="hero-copy">
          <div className="eyebrow"><span className="eyebrow-dot" /> THE SMARTER WAY TO BUILD LOYALTY</div>
          <h1 className="nima-heading">
            Grow smarter.<br />
            <span className="nima-gradient-text">Stay closer.</span>
          </h1>
          <p className="hero-description">
            A thoughtful digital loyalty experience that brings your business
            and your customers closer — one visit at a time.
          </p>
          <div className="hero-actions">
            <a className="nima-button" href="#platform">Explore NIMA <span aria-hidden="true">↗</span></a>
            <span className="hero-caption">A new standard for customer loyalty.</span>
          </div>
        </div>

        <div className="visual-wrap" aria-label="NIMA loyalty card preview">
          <div className="orbit orbit-one" />
          <div className="orbit orbit-two" />
          <div className="loyalty-card nima-glass">
            <div className="card-top">
              <span className="card-brand">NIMA<span>.</span></span>
              <span className="card-chip">LOYALTY PASS</span>
            </div>
            <div className="card-middle">
              <span className="card-label">YOUR NEXT REWARD IS CLOSER</span>
              <strong>Good things<br />add up.</strong>
            </div>
            <div className="stamp-row" aria-hidden="true">
              {range(8).map((item) => <span className={item < 5 ? "stamp filled" : "stamp"} key={item}>{item < 5 ? "✦" : ""}</span>)}
            </div>
            <div className="card-bottom"><span>5 OF 8 VISITS</span><span>MEMBER CARD</span></div>
          </div>
          <div className="floating-note note-top nima-glass"><span className="note-icon">✦</span><span><b>Every visit matters</b><small>Reward the moments that count.</small></span></div>
          <div className="floating-note note-bottom nima-glass"><span className="mini-bars"><i /><i /><i /></span><span><b>Built to bring them back</b><small>Simple loyalty. Lasting connection.</small></span></div>
        </div>
      </section>

      <section className="highlights" id="platform">
        <div className="section-intro">
          <span className="section-kicker">THE NIMA APPROACH</span>
          <h2>Make every connection<br />count.</h2>
        </div>
        <div className="highlight-grid">
          {highlights.map((item) => (
            <article className="nima-card highlight-card" key={item.number}>
              <span className="highlight-number">{item.number}</span>
              <h3>{item.title}</h3>
              <p>{item.description}</p>
            </article>
          ))}
        </div>
      </section>

      <footer className="footer">
        <span className="footer-logo">NIMA</span>
        <span>GROW SMARTER.</span>
        <span>© {new Date().getFullYear()} NIMA</span>
      </footer>
    </main>
  );
}

function range(length: number) {
  return Array.from({ length }, (_, index) => index);
}
