"""Optional, single-owner production scan endpoint. No caller-supplied AWS targets."""
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler

import boto3
from botocore import UNSIGNED
from botocore.config import Config
from engine.scanner import Collector, REGION


def scan(headers, env):
    secret = env.get("SENTINEL_SCAN_TOKEN", "")
    role = env.get("SENTINEL_ROLE_ARN", "")
    region = env.get("SENTINEL_REGION", "")
    if (env.get("VERCEL_ENV") != "production" or not re.fullmatch("[a-f0-9]{64}", secret)
            or not re.fullmatch(r"arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+", role)
            or not REGION.fullmatch(region)):
        return 503, {"error": "Hosted scans are not configured. Use the CloudShell scanner or configure the read-only role."}
    if not hmac.compare_digest(headers.get("Authorization", "").encode(), ("Bearer " + secret).encode()):
        return 401, {"error": "A valid workspace scan token is required."}
    oidc = headers.get("x-vercel-oidc-token")
    if not oidc:
        return 503, {"error": "Vercel OIDC is unavailable."}
    try:
        deadline = time.monotonic() + 88
        sts = boto3.client("sts", region_name=region, config=Config(signature_version=UNSIGNED, connect_timeout=3, read_timeout=6, retries={"total_max_attempts":2}))
        creds = sts.assume_role_with_web_identity(RoleArn=role, RoleSessionName="CloudSentinel",
                                                 WebIdentityToken=oidc, DurationSeconds=900)["Credentials"]
        session = boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                                aws_session_token=creds["SessionToken"], region_name=region)
        report = Collector(session, region, deadline).run()
        if report["account"] != role.split(":")[4]:
            return 502, {"error":"Unexpected AWS account."}
        if len(json.dumps(report)) > 4000000:
            return 413, {"error":"Use the CloudShell scanner for this account size."}
        return 200, report
    except Exception:
        return 502, {"error":"AWS scan failed. Check the role trust, region and permissions."}


class handler(BaseHTTPRequestHandler):
    def reply(self, status, data):
        self.send_response(status)
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_GET(self):
        self.reply(200, {"service": "cloudsentinel", "schema": 1})

    def do_POST(self):
        self.reply(*scan(self.headers, os.environ))
