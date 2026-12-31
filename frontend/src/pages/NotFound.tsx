import { Link } from "react-router-dom";

export function NotFound() {
  return (
    <section className="empty">
      <h1>Not found</h1>
      <p>
        <Link to="/">Back to the applications</Link>
      </p>
    </section>
  );
}
