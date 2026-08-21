// Sentry is a no-op unless SENTRY_DSN / NEXT_PUBLIC_SENTRY_DSN is set.
export async function register() {
  const dsn = process.env.SENTRY_DSN ?? process.env.NEXT_PUBLIC_SENTRY_DSN;
  if (!dsn) return;
  const Sentry = await import("@sentry/nextjs");
  const { scrub } = await import("@/lib/sentry-scrub");
  Sentry.init({ dsn, tracesSampleRate: 0.05, beforeSend: scrub, beforeSendTransaction: scrub });
}
