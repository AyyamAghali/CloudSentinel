#!/usr/bin/env python3
"""CloudSentinel AWS collector. Requires Python 3.9+ and boto3. Never reads object contents."""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
from contextlib import contextmanager

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

BLOCKS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
REGION = re.compile(r"[a-z]{2}(?:-[a-z]+){1,3}-[0-9]{1,2}")
CONFIG = Config(connect_timeout=3, read_timeout=6, retries={"total_max_attempts": 2, "mode": "standard"})


def code(error):
    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code", "ClientError")
    return type(error).__name__


def many(value):
    return value if isinstance(value, list) else [value]


def admin_policy(document):
    return any(s.get("Effect") == "Allow" and not s.get("Condition")
               and "*" in many(s.get("Action")) and "*" in many(s.get("Resource"))
               for s in many(document.get("Statement", [])))


def exposed(rules, port):
    for rule in rules:
        if str(rule.get("IpProtocol")) not in ("-1", "tcp", "6"):
            continue
        if str(rule["IpProtocol"]) != "-1" and not (rule.get("FromPort", 65536) <= port <= rule.get("ToPort", -1)):
            continue
        if any(r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", [])):
            return True
        if any(r.get("CidrIpv6") == "::/0" for r in rule.get("Ipv6Ranges", [])):
            return True
    return False


class Collector:
    def __init__(self, session, region, deadline=None):
        if not REGION.fullmatch(region):
            raise ValueError("Invalid AWS region")
        self.session, self.region, self.deadline = session, region, deadline
        self.rows, self.errors = [], []
        self.clients = {}
        self.account = self.client("sts").get_caller_identity()["Account"]

    def client(self, service, region=None):
        key = service, region or self.region
        if key not in self.clients:
            self.clients[key] = self.session.client(service, region_name=key[1], config=CONFIG)
        return self.clients[key]

    def budget(self):
        if self.deadline and (time.monotonic() > self.deadline or len(self.rows) + len(self.errors) >= 8000):
            raise TimeoutError("Scan limit reached")

    def check(self, control, resource, passed, evidence):
        self.budget()
        self.rows.append(dict(id=control, resource=resource, status="pass" if passed else "fail", evidence=evidence))

    @contextmanager
    def guard(self, controls, resource):
        self.budget()
        try:
            yield
        except (BotoCoreError, ClientError, KeyError, TypeError, ValueError) as exc:
            self.errors.append(dict(scope=controls, resource=resource, reason=code(exc)))

    def items(self, client, operation, key, **kwargs):
        for page in client.get_paginator(operation).paginate(**kwargs):
            self.budget()
            yield from page[key]

    def iam(self):
        iam = self.client("iam")
        with self.guard("IAM.1 IAM.2", "Root"):
            summary = iam.get_account_summary()["SummaryMap"]
            for field, expected, control in [("AccountMFAEnabled", 1, "IAM.1"), ("AccountAccessKeysPresent", 0, "IAM.2")]:
                with self.guard(control, "Root"):
                    self.check(control, "Root", summary[field] == expected, f"{field} = {summary[field]}")
        with self.guard("IAM.3", "Password policy"):
            try:
                length = iam.get_account_password_policy()["PasswordPolicy"]["MinimumPasswordLength"]
                evidence = f"Minimum length = {length}"
            except ClientError as exc:
                if code(exc) != "NoSuchEntity":
                    raise
                length, evidence = 0, "Default AWS password policy"
            self.check("IAM.3", "Password policy", length >= 14, evidence)
        with self.guard("IAM.4", "Users"):
            for user in self.items(iam, "list_users", "Users"):
                name = user["UserName"]
                with self.guard("IAM.4", name):
                    try:
                        iam.get_login_profile(UserName=name)
                    except ClientError as exc:
                        if code(exc) == "NoSuchEntity":
                            continue
                        raise
                    mfa = bool(iam.list_mfa_devices(UserName=name)["MFADevices"])
                    self.check("IAM.4", name, mfa, "MFA enrolled" if mfa else "Console login without MFA")
        with self.guard("IAM.5", "Customer-managed policies"):
            for policy in self.items(iam, "list_policies", "Policies", Scope="Local"):
                arn = policy["Arn"]
                with self.guard("IAM.5", arn):
                    doc = iam.get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])["PolicyVersion"]["Document"]
                    broad = admin_policy(doc)
                    self.check("IAM.5", arn, not broad, "Unconditional Allow * on *" if broad else "No unconditional all-action wildcard")

    def blocks(self, client, control, name, **kwargs):
        with self.guard(control, name):
            try:
                settings = client.get_public_access_block(**kwargs)["PublicAccessBlockConfiguration"]
            except ClientError as exc:
                if code(exc) != "NoSuchPublicAccessBlockConfiguration":
                    raise
                settings = {}
            missing = [key for key in BLOCKS if not settings.get(key)]
            self.check(control, name, not missing, "Off: " + ", ".join(missing) if missing else "All four blocks enabled")

    def s3(self):
        self.blocks(self.client("s3control"), "S3.1", "Account", AccountId=self.account)
        s3 = self.client("s3")
        with self.guard("S3.2 S3.3 S3.4", "Regional buckets"):
            # Region-specific listing avoids calling out-of-scope bucket endpoints.
            for bucket in self.items(s3, "list_buckets", "Buckets", BucketRegion=self.region):
                name = bucket["Name"]
                self.blocks(s3, "S3.2", name, Bucket=name, ExpectedBucketOwner=self.account)
                with self.guard("S3.3", name):
                    try:
                        public = s3.get_bucket_policy_status(Bucket=name, ExpectedBucketOwner=self.account)["PolicyStatus"]["IsPublic"]
                        detail = f"Policy IsPublic = {public}"
                    except ClientError as exc:
                        if code(exc) != "NoSuchBucketPolicy":
                            raise
                        public, detail = False, "No bucket policy"
                    self.check("S3.3", name, not public, detail)
                with self.guard("S3.4", name):
                    version = s3.get_bucket_versioning(Bucket=name, ExpectedBucketOwner=self.account).get("Status", "Disabled")
                    self.check("S3.4", name, version == "Enabled", f"Versioning = {version}")

    def ec2(self):
        ec2 = self.client("ec2")
        with self.guard("EC2.1 EC2.2", "Security groups"):
            for group in self.items(ec2, "describe_security_groups", "SecurityGroups"):
                for control, port in (("EC2.1", 22), ("EC2.2", 3389)):
                    opened = exposed(group["IpPermissions"], port)
                    self.check(control, group["GroupId"], not opened,
                               f"TCP {port} allowed from anywhere" if opened else f"No world-open TCP {port} rule")
        with self.guard("EC2.3", self.region):
            active = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
            self.check("EC2.3", self.region, active, f"Encryption by default = {active}")
        with self.guard("EC2.4", "Instances"):
            for reservation in self.items(ec2, "describe_instances", "Reservations"):
                for instance in reservation["Instances"]:
                    if instance["State"]["Name"] in ("terminated", "shutting-down"):
                        continue
                    name = instance["InstanceId"]
                    with self.guard("EC2.4", name):
                        meta = instance["MetadataOptions"]
                        safe = meta["HttpEndpoint"] == "disabled" or meta["HttpTokens"] == "required"
                        self.check("EC2.4", name, safe, f"Endpoint {meta['HttpEndpoint']}, tokens {meta.get('HttpTokens','unknown')}")

    def rds(self):
        with self.guard("RDS.1 RDS.2 RDS.3", "DB instances"):
            for db in self.items(self.client("rds"), "describe_db_instances", "DBInstances"):
                for control, field, test in [("RDS.1", "PubliclyAccessible", lambda x: x is False),
                                             ("RDS.2", "StorageEncrypted", lambda x: x is True),
                                             ("RDS.3", "BackupRetentionPeriod", lambda x: x > 0)]:
                    name = db["DBInstanceIdentifier"]
                    with self.guard(control, name):
                        self.check(control, name, test(db[field]), f"{field} = {db[field]}")

    def trails(self):
        with self.guard("CT.1 CT.2", "Multi-region trails"):
            trails = self.client("cloudtrail").describe_trails(includeShadowTrails=True)["trailList"]
            active, unknown = 0, False
            for t in trails:
                if not t["IsMultiRegionTrail"]:
                    continue
                arn = t["TrailARN"]
                with self.guard("CT.2", arn):
                    integrity = t["LogFileValidationEnabled"]
                    self.check("CT.2", arn, integrity, f"Log validation = {integrity}")
                with self.guard("CT.1", arn):
                    unknown_this = True
                    status = self.client("cloudtrail", t["HomeRegion"]).get_trail_status(Name=arn)
                    active += int(status["IsLogging"])
                    unknown_this = False
                unknown |= unknown_this
            if active or not unknown:
                self.check("CT.1", "Account", active > 0, f"Confirmed logging multi-region trails = {active}")

    def run(self):
        try:
            for fn, name in [(self.iam,"IAM"),(self.s3,"S3"),(self.ec2,"EC2"),(self.rds,"RDS"),(self.trails,"CT")]:
                with self.guard(name, "Service"):
                    fn()
        except TimeoutError:
            self.errors.append(dict(scope="All", resource="Remaining resources", reason="ScanLimitReached"))
        if len(self.rows) + len(self.errors) > 50000:
            raise ValueError("Report exceeds 50,000 records")
        return dict(schema="cloudsentinel/1", account=self.account, region=self.region,
                    scannedAt=dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
                    results=self.rows, errors=self.errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region")
    parser.add_argument("--profile")
    parser.add_argument("--output", default="scan.json")
    args = parser.parse_args()
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        region = args.region or session.region_name
        if not region:
            parser.error("Set --region or configure an AWS region.")
        report = Collector(session, region).run()
        data = json.dumps(report, separators=(",", ":"))
        if len(data.encode()) > 16 * 1024 * 1024:
            raise ValueError("Report too large")
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(data)
        print(f"Saved {len(report['results'])} evaluations and {len(report['errors'])} collection errors to {args.output}.")
        return 2 if report["errors"] else 0
    except FileExistsError:
        sys.exit("File already exists. Choose another --output filename.")
    except (BotoCoreError, ClientError, OSError, ValueError) as exc:
        sys.exit(f"Scan failed ({code(exc)}). Check AWS identity, region, SDK version and output path.")


if __name__ == "__main__":
    sys.exit(main())
