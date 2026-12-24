import { isRouteErrorResponse, Link, useRouteError } from "react-router";
import { Card, PageHeader, Pill } from "../design-system";
import { PORTS } from "../api/ports/registry";
import type { PageDef } from "./nav";

/** Placeholder for a page whose increment is not built yet: shows its spec, never fake content. */
export function PlannedPage({ page }: { page: PageDef }) {
  return (
    <>
      <PageHeader title={page.title} subtitle={page.purpose} srs={page.srs} />
      <Card title="Planned page" subtitle={`delivered in increment ${page.increment}`}>
        <p className="dim" style={{ marginTop: 0 }}>
          The navigation, route and data wiring for this page are fixed; its content is built in increment {page.increment}. Nothing
          on this page is simulated.
        </p>
        {page.sources.length > 0 && (
          <>
            <h4 className="faint" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: 0.5, margin: "16px 0 8px" }}>Data sources</h4>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {page.sources.map((src) => (
                <Pill key={src} tone="info">
                  <span className="mono">{src}</span>
                </Pill>
              ))}
            </div>
          </>
        )}
        {page.ports && page.ports.length > 0 && (
          <>
            <h4 className="faint" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: 0.5, margin: "16px 0 8px" }}>GRC integration ports</h4>
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {page.ports.map((p) => (
                <li key={p}>
                  <span className="mono">{p}</span> <span className="dim">— {PORTS[p].purpose}</span>
                </li>
              ))}
            </ul>
          </>
        )}
        <p style={{ marginBottom: 0, marginTop: 18 }}>
          <Link to="/" className="dim">
            ← Back to the dashboard
          </Link>
        </p>
      </Card>
    </>
  );
}

/** Route error screen: a page crash stays inside the layout instead of blanking the app. */
export function RouteError() {
  const err = useRouteError();
  const msg = isRouteErrorResponse(err) ? `${err.status} ${err.statusText}` : err instanceof Error ? err.message : String(err);
  return (
    <div style={{ padding: 32 }}>
      <PageHeader title="Something went wrong on this page" subtitle="The rest of the platform is unaffected." />
      <Card>
        <pre className="mono" style={{ whiteSpace: "pre-wrap", margin: 0, color: "var(--ink-2)" }}>{msg}</pre>
        <p style={{ marginBottom: 0 }}>
          <Link to="/">Go to the dashboard</Link>
        </p>
      </Card>
    </div>
  );
}

export function NotFound() {
  return (
    <>
      <PageHeader title="Page not found" subtitle="This address is not part of the platform." />
      <Link to="/">Go to the dashboard</Link>
    </>
  );
}
