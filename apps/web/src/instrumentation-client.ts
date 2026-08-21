import * as Sentry from "@sentry/nextjs";
import { scrub } from "@/lib/sentry-scrub";

if (process.env.NEXT_PUBLIC_SENTRY_DSN) {
  Sentry.init({ dsn: process.env.NEXT_PUBLIC_SENTRY_DSN, tracesSampleRate: 0.05, beforeSend: scrub, beforeSendTransaction: scrub });
}
