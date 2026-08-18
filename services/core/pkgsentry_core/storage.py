from functools import lru_cache

import boto3

from .config import settings


@lru_cache
def s3():
    s = settings()
    return boto3.client(
        "s3",
        endpoint_url=s.s3_endpoint,
        aws_access_key_id=s.s3_access_key,
        aws_secret_access_key=s.s3_secret_key,
    )


def ensure_bucket() -> None:
    client = s3()
    try:
        client.head_bucket(Bucket=settings().s3_bucket)
    except Exception:
        client.create_bucket(Bucket=settings().s3_bucket)


def put_file(key: str, path: str) -> None:
    s3().upload_file(path, settings().s3_bucket, key)
