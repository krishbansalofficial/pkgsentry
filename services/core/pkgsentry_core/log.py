import logging

import structlog


def setup_logging(level: int = logging.INFO) -> None:
    logging.basicConfig(level=level, format="%(message)s")
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
    )


def init_sentry(dsn: str | None) -> None:
    if not dsn:
        return  # no-op without a DSN
    import sentry_sdk

    sentry_sdk.init(dsn=dsn, traces_sample_rate=0.05)


log = structlog.get_logger()
