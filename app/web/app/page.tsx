import Link from "next/link";

export default function HomePage() {
  return (
    <main className="hero page-shell">
      <section className="card hero-card" aria-labelledby="home-heading">
        <p className="muted">University Residence Security</p>

        <h1 id="home-heading" className="title">
          Residence Visitor Access Management
        </h1>

        <p className="hero-copy">
          Students register visitors in advance. Security officers validate
          approved visitor access codes and record entry, exit, denied access
          and suspicious access attempts.
        </p>

        <div className="row action-row">
          <Link className="btn" href="/login">
            Login
          </Link>

          <Link className="btn secondary" href="/register">
            Create student account
          </Link>
        </div>
      </section>
    </main>
  );
}