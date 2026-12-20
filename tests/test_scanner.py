import json
import unittest
import boto3
from botocore.stub import Stubber
from pathlib import Path
from unittest.mock import MagicMock, patch
from botocore.exceptions import ClientError
from engine.scanner import Collector, exposed, admin_policy
from api.scan import scan


def denied():
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "sensitive text"}}, "Read")


class Checks(unittest.TestCase):
    def setUp(self):
        self.services = {}
        self.session = MagicMock()
        self.session.client.side_effect = lambda s, **kw: self.services.setdefault(s, MagicMock())
        self.collector = Collector(self.session, "eu-central-1")
        self.collector.account = "123456789012"

    def pages(self, service, records):
        def paginator(op):
            obj = MagicMock()
            obj.paginate.return_value = records[op]
            return obj
        self.collector.client(service).get_paginator.side_effect = paginator

    def test_sdk_regional_inventory_and_missing_policy(self):
        # Exercise the installed SDK's serializer, error shapes and paginator offline.
        session = boto3.Session(aws_access_key_id="unit", aws_secret_access_key="unit", region_name="eu-central-1")
        account = "123456789012"
        s3 = session.client("s3")
        ctl = session.client("s3control")
        self.collector.clients.update({("s3", "eu-central-1"):s3, ("s3control", "eu-central-1"):ctl})
        bucket = {"Bucket":"unit-inventory", "ExpectedBucketOwner":account}
        with Stubber(s3) as stub, Stubber(ctl) as account_stub:
            account_stub.add_client_error("get_public_access_block","NoSuchPublicAccessBlockConfiguration",
                                          http_status_code=404,expected_params={"AccountId":account})
            stub.add_response("list_buckets",{"Buckets":[{"Name":bucket["Bucket"]}]},{"BucketRegion":"eu-central-1"})
            stub.add_client_error("get_public_access_block","AccessDenied",http_status_code=403,expected_params=bucket)
            stub.add_client_error("get_bucket_policy_status","NoSuchBucketPolicy",http_status_code=404,expected_params=bucket)
            stub.add_response("get_bucket_versioning",{"Status":"Enabled"},bucket)
            self.collector.s3()
            stub.assert_no_pending_responses()
            account_stub.assert_no_pending_responses()
        self.assertEqual({r["id"]:r["status"] for r in self.collector.rows},
                         {"S3.1":"fail","S3.3":"pass","S3.4":"pass"})
        self.assertEqual(self.collector.errors[0]["scope"],"S3.2")

    def test_ingress(self):
        rule = dict(IpProtocol="tcp", FromPort=20, ToPort=22, Ipv6Ranges=[{"CidrIpv6": "::/0"}])
        self.assertTrue(exposed([rule], 22))
        self.assertFalse(exposed([rule], 3389))
        self.assertFalse(exposed([dict(rule, IpProtocol="udp")], 22))
        self.assertTrue(exposed([dict(IpProtocol="-1", IpRanges=[{"CidrIp":"0.0.0.0/0"}])],3389))
        self.assertFalse(exposed([dict(rule, Ipv6Ranges=[], IpRanges=[{"CidrIp":"10.0.0.0/8"}])],22))

    def test_admin_statement(self):
        stmt = dict(Effect="Allow", Action=["*"], Resource="*")
        self.assertTrue(admin_policy({"Statement":stmt}))
        self.assertFalse(admin_policy({"Statement":[dict(stmt,Effect="Deny")]}))
        self.assertFalse(admin_policy({"Statement":[dict(stmt,Condition={"Bool":{}})]}))

    def test_partial_access_is_redacted(self):
        self.collector.client("iam").get_account_summary.side_effect=denied()
        self.collector.iam()
        self.assertEqual(self.collector.errors[0],dict(scope="IAM.1 IAM.2",resource="Root",reason="AccessDenied"))

    def test_trail_status_unknown(self):
        ct = self.collector.client("cloudtrail")
        ct.describe_trails.return_value={"trailList":[dict(IsMultiRegionTrail=True,TrailARN="trail",HomeRegion="eu-central-1",LogFileValidationEnabled=True)]}
        ct.get_trail_status.side_effect=denied()
        self.collector.trails()
        self.assertEqual([r["id"] for r in self.collector.rows],["CT.2"])
        self.assertEqual(self.collector.errors[0]["scope"],"CT.1")

    def test_budget(self):
        self.collector.deadline=1
        self.assertEqual(self.collector.run()["errors"][0]["reason"],"ScanLimitReached")

    def test_all_controls_and_pagination(self):
        iam=self.collector.client("iam")
        iam.get_account_summary.return_value={"SummaryMap":{"AccountMFAEnabled":1,"AccountAccessKeysPresent":0}}
        iam.get_account_password_policy.return_value={"PasswordPolicy":{"MinimumPasswordLength":12}}
        self.pages("iam", {"list_users":[{"Users":[]},{"Users":[{"UserName":"alice"}]}],"list_policies":[{"Policies":[dict(Arn="policy",DefaultVersionId="v1")]}]})
        iam.list_mfa_devices.return_value={"MFADevices":[]}
        iam.get_policy_version.return_value={"PolicyVersion":{"Document":{"Statement":[]}}}
        self.pages("s3",{"list_buckets":[{"Buckets":[{"Name":"bucket"}]}]})
        for s in ("s3","s3control"):
            self.collector.client(s).get_public_access_block.return_value={"PublicAccessBlockConfiguration":{}}
        s3=self.collector.client("s3")
        s3.get_bucket_policy_status.return_value={"PolicyStatus":{"IsPublic":True}}
        s3.get_bucket_versioning.return_value={}
        self.pages("ec2",{"describe_security_groups":[{"SecurityGroups":[dict(GroupId="sg",IpPermissions=[])]}],
          "describe_instances":[{"Reservations":[{"Instances":[dict(InstanceId="i",State={"Name":"running"},MetadataOptions={"HttpTokens":"required","HttpEndpoint":"enabled"})]}]}]})
        self.collector.client("ec2").get_ebs_encryption_by_default.return_value={"EbsEncryptionByDefault":True}
        self.pages("rds",{"describe_db_instances":[{"DBInstances":[dict(DBInstanceIdentifier="db",PubliclyAccessible=True,StorageEncrypted=True,BackupRetentionPeriod=0)]}]})
        ct=self.collector.client("cloudtrail")
        ct.describe_trails.return_value={"trailList":[dict(IsMultiRegionTrail=True,TrailARN="trail",HomeRegion="eu-central-1",LogFileValidationEnabled=True)]}
        ct.get_trail_status.return_value={"IsLogging":True}
        report=self.collector.run()
        self.assertEqual(report["errors"],[])
        by_id={r["id"]:r["status"] for r in report["results"]}
        self.assertEqual(set(by_id),{r[0] for r in json.loads(Path("src/controls.json").read_text())})
        self.assertEqual({k for k,v in by_id.items() if v=="fail"},{"IAM.3","IAM.4","S3.1","S3.2","S3.3","S3.4","RDS.1","RDS.3"})
        json.dumps(report)

    @patch("api.scan.boto3.client")
    def test_hosted_scans_fail_closed(self,client):
        env=dict(VERCEL_ENV="production",SENTINEL_REGION="eu-central-1",SENTINEL_SCAN_TOKEN="b"*64,SENTINEL_ROLE_ARN="arn:aws:iam::123456789012:role/Read")
        self.assertEqual(scan({}, {})[0],503)
        self.assertEqual(scan({}, env)[0],401)
        headers={"Authorization":"Bearer "+"b"*64}
        self.assertEqual(scan(headers, env)[0],503)
        headers["x-vercel-oidc-token"]="token"
        self.assertEqual(scan(headers,dict(env,VERCEL_ENV="preview"))[0],503)
        client.assert_not_called()
        client.return_value.assume_role_with_web_identity.side_effect=denied()
        status,data=scan(headers,env)
        self.assertEqual(status,502)
        self.assertNotIn("sensitive text",str(data))


if __name__ == "__main__":
    unittest.main()
