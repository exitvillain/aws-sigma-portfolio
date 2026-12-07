# AWS CloudTrail Sigma Detection Engineering Portfolio

A collection of custom **Sigma detection rules** engineered against **AWS CloudTrail** telemetry from adversarial cloud simulations ([CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat)), paired with an automated Python validation harness that verifies true-positive alerting against attack logs and false-positive suppression against benign administrative activity.

## Detection Coverage

| Rule File | AWS Service | Attack Vector / CloudGoat Scenario | MITRE ATT&CK | Severity |
| :--- | :--- | :--- | :--- | :--- |
| `aws_ec2_imds_credential_theft.yml` | STS / EC2 | Instance profile role credentials invoked from external IPs (`ec2_ssrf`) | `T1552.005` (Cloud Instance Metadata API) | High |
| `aws_beanstalk_secret_scraping.yml` | S3| Elastic Beanstalk | Non-service identities enumerating `elasticbeanstalk-*` deployment buckets (`beanstalk_secrets`) | `T1552.001` (Credentials in Files) | Medium |
| `aws_sns_unauthorized_subscription.yml` | SNS | Unauthorized external HTTP/HTTPS/Email subscriptions to internal SNS topics (`sns_secrets`) | `T1530` (Data from Cloud Storage) | High |
| `aws_lambda_code_modification.yml` | Lambda | Non-CI/CD identities modifying Lambda function code or config (`lambda_privesc`) | `T1548` (Abuse Elevation Control Mechanism) | High |
| `aws_iam_privilege_escalation.yml` | IAM | Policy attachment, inline policy injection, or access key creation (`lambda_privesc`) | `T1098.001` / `T1098.003` (Account Manipulation) | High |

## Repository Structure

- `.github/workflows/validate.yml` - CI pipeline running rule validation on push
- `rules/` - Sigma detection rules (YAML)
-  samples/` - Sanitized positive (attack) & negative (benign) CloudTrail events
-  scripts/test_detections.py` - Automated validation runner supporting Sigma modifiers & filters

## Running Local Validation

    pip install pyyaml
    python3 scripts/test_detections.py

## Engineering & Tuning Notes

* **Telemetry Sanitization:** All sample JSON events under `samples/` have been scrubbed of real AWS account IDs (`123456789012`), source IP addresses (`198.51.100.42` RFC 5737 documentation range), and session identifiers.
* **False-Positive Reduction:** Each rule incorporates explicit `filter_*` exclusion blocks for expected AWS service-linked roles, EC2 instance roles, and CI/CD deployment principals (`github-actions-deploy`, `terraform-deploy`) to minimize alert fatigue in production SOC environments.
