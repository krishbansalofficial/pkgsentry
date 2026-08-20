import type { ErrorEvent } from "@sentry/nextjs";

// Never ship cookies, auth headers, request bodies or user identity to Sentry.
export function scrub(e: ErrorEvent): ErrorEvent {
  if (e.request) {
    delete e.request.cookies;
    delete e.request.headers;
    delete e.request.data;
  }
  delete e.user;
  delete e.extra;
  return e;
}
