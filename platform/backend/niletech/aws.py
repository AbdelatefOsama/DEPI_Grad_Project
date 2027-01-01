"""boto3 clients, a short-lived cache, and error handling for AWS calls.

The service uses the EC2 instance profile (deploy/iam-policy.json). Every page section
calls AWS through `section()`, so a missing resource or permission shows up as a clear
message on that section instead of breaking the page.
"""

import logging
import threading
import time

log = logging.getLogger("niletech.aws")

NOT_FOUND_CODES = {
    "ResourceNotFoundException", "NoSuchEntity", "NoSuchEntityException", "WAFNonexistentItemException",
    "NoSuchDistribution", "QueueDoesNotExist", "AWS.SimpleQueueService.NonExistentQueue", "NotFoundException",
    "TrailNotFoundException", "NoSuchPublicAccessBlockConfiguration", "BadRequestException",
}
DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError", "Client.UnauthorizedOperation"}


class NotConfigured(Exception):
    """A required setting is empty or the AWS resource doesn't exist."""


class AwsError(Exception):
    def __init__(self, kind, message, code=""):
        super().__init__(message)
        self.kind, self.message, self.code = kind, message, code


def classify(error):
    """Turn a botocore error into AwsError(kind=denied|missing|error)."""
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, EndpointConnectionError

    if isinstance(error, AwsError):
        return error
    if isinstance(error, NoCredentialsError):
        return AwsError("error", "No AWS credentials. Attach the platform IAM role to the instance.", "NoCredentials")
    if isinstance(error, EndpointConnectionError):
        return AwsError("error", "AWS can't be reached from the instance. Check the NAT gateway or the VPC endpoints.", "Endpoint")
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "")
        message = error.response.get("Error", {}).get("Message", str(error))
        if code in DENIED_CODES:
            return AwsError("denied", f"The platform role is not allowed to call this API ({message[:180]}).", code)
        if code in NOT_FOUND_CODES or code.endswith("NotFound") or code.startswith("NoSuch"):
            return AwsError("missing", message[:240], code)
        return AwsError("error", f"{code}: {message[:240]}", code)
    if isinstance(error, BotoCoreError):
        return AwsError("error", str(error)[:240], type(error).__name__)
    return AwsError("error", str(error)[:240], type(error).__name__)


class Aws:
    def __init__(self, config):
        self.config = config
        self._clients = {}
        self._lock = threading.Lock()
        self._cache = {}
        self._session = None

    def client(self, service, region=None):
        region = region or self.config.region
        key = (service, region)
        with self._lock:
            if key not in self._clients:
                import boto3
                from botocore.config import Config as BotoConfig

                if self._session is None:
                    self._session = boto3.session.Session()
                self._clients[key] = self._session.client(
                    service, region_name=region,
                    config=BotoConfig(retries={"max_attempts": 4, "mode": "standard"}, connect_timeout=5, read_timeout=20,
                                      user_agent_extra="niletech-security-platform"),
                )
            return self._clients[key]

    def cached(self, key, ttl, loader):
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(key)
            if hit and now - hit[0] < ttl:
                return hit[1]
        value = loader()
        with self._lock:
            self._cache[key] = (now, value)
        return value

    def invalidate(self, prefix=""):
        with self._lock:
            for key in [k for k in self._cache if str(k).startswith(prefix)]:
                del self._cache[key]

    def account_id(self):
        return self.cached("sts:account", 3600, lambda: self.client("sts").get_caller_identity()["Account"])

    def paginate(self, service, operation, key, region=None, **kwargs):
        paginator = self.client(service, region).get_paginator(operation)
        items = []
        for page in paginator.paginate(**kwargs):
            items.extend(page.get(key, []))
        return items


def section(fn, *args, **kwargs):
    """Run one page section. Returns {"ok": True, "data": ...} or {"ok": False, "kind": ..., "message": ...}."""
    try:
        return {"ok": True, "data": fn(*args, **kwargs)}
    except NotConfigured as error:
        return {"ok": False, "kind": "not_configured", "message": str(error)}
    except Exception as error:  # noqa: BLE001 - every AWS failure is reported on the page
        err = classify(error)
        if err.kind == "error":
            log.warning("AWS call failed in %s: %s", getattr(fn, "__name__", fn), err.message)
        return {"ok": False, "kind": err.kind, "message": err.message, "code": err.code}


def tags_of(resource):
    return {t["Key"]: t["Value"] for t in resource.get("Tags", []) or []}
