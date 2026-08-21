// Never ship cookies, auth headers, bodies, query strings, breadcrumbs or user identity to Sentry.
type Scrubbable = {
  request?: { cookies?: unknown; headers?: unknown; data?: unknown; query_string?: unknown; url?: string };
  user?: unknown;
  extra?: unknown;
  breadcrumbs?: unknown;
  contexts?: Record<string, unknown>;
};

export function scrub<T extends Scrubbable>(e: T): T {
  if (e.request) {
    delete e.request.cookies;
    delete e.request.headers;
    delete e.request.data;
    delete e.request.query_string;
    if (e.request.url) e.request.url = e.request.url.split("?")[0];
  }
  delete e.user;
  delete e.extra;
  delete e.breadcrumbs;
  if (e.contexts) delete e.contexts.response;
  return e;
}
