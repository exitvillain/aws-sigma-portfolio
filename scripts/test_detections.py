import json
import sys
import yaml

def get_nested_value(data, dotted_key):
    keys = dotted_key.split(".")
    val = data
    for k in keys:
        if isinstance(val, dict) and k in val:
            val = val[k]
        else:
            return None
    return val

def match_condition(event, key_expr, expected):
    expected_list = expected if isinstance(expected, list) else [expected]
    if key_expr.endswith("|contains"):
        actual = str(get_nested_value(event, key_expr.replace("|contains", "")) or "")
        return any(sub in actual for sub in expected_list)
    if key_expr.endswith("|startswith"):
        actual = str(get_nested_value(event, key_expr.replace("|startswith", "")) or "")
        return any(actual.startswith(prefix) for prefix in expected_list)
    actual = get_nested_value(event, key_expr)
    return actual in expected_list

def evaluate_rule(rule, event):
    det = rule["detection"]
    sel = det["selection"]

    for key, expected in sel.items():
        if not match_condition(event, key, expected):
            return False

    for block_name, block_rules in det.items():
        if block_name.startswith("filter_") and isinstance(block_rules, dict):
            for key, excluded_vals in block_rules.items():
                if match_condition(event, key, excluded_vals):
                    return False

    return True

TEST_SUITES = [
    {
        "rule": "rules/aws_ec2_imds_credential_theft.yml",
        "positive": "samples/positive_ec2_ssrf.json",
        "negative": "samples/negative_ec2_ssrf.json",
        "pos_label": "Real CloudGoat SSRF Attack",
        "neg_label": "Simulated Benign NAT Traffic",
    },
    {
        "rule": "rules/aws_beanstalk_secret_scraping.yml",
        "positive": "samples/positive_beanstalk.json",
        "negative": "samples/negative_beanstalk.json",
        "pos_label": "Real CloudGoat Low-Priv Beanstalk S3 Enumeration",
        "neg_label": "Real Benign EB Instance Role Activity",
    },
    {
        "rule": "rules/aws_sns_unauthorized_subscription.yml",
        "positive": "samples/positive_sns.json",
        "negative": "samples/negative_sns.json",
        "pos_label": "CloudGoat SNS Secrets Unauthorized Subscription",
        "neg_label": "Simulated Terraform Internal Webhook",
    },
    {
        "rule": "rules/aws_lambda_code_modification.yml",
        "positive": "samples/positive_lambda_modify.json",
        "negative": "samples/negative_lambda_modify.json",
        "pos_label": "CloudGoat Lambda PrivEsc UpdateFunctionCode",
        "neg_label": "Simulated GitHub Actions Lambda Deploy",
    },
    {
        "rule": "rules/aws_iam_privilege_escalation.yml",
        "positive": "samples/positive_iam_privesc.json",
        "negative": "samples/negative_iam_privesc.json",
        "pos_label": "CloudGoat Lambda PrivEsc AttachUserPolicy",
        "neg_label": "Simulated IAM Admin Role Activity",
    },
]

all_passed = True
for suite in TEST_SUITES:
    with open(suite["rule"]) as f:
        rule = yaml.safe_load(f)
    with open(suite["positive"]) as f:
        pos_event = json.load(f)
    with open(suite["negative"]) as f:
        neg_event = json.load(f)

    pos_match = evaluate_rule(rule, pos_event)
    neg_match = evaluate_rule(rule, neg_event)

    print(f"[+] Rule Loaded: {rule['title']}")
    print(f"[*] Positive Sample ({suite['pos_label']}): {'ALERT FIRED (PASS)' if pos_match else 'MISSED (FAIL)'}")
    print(f"[*] Negative Sample ({suite['neg_label']}): {'ALERT FIRED (FALSE POSITIVE - FAIL)' if neg_match else 'IGNORED (PASS)'}\n")

    if not pos_match or neg_match:
        all_passed = False

if not all_passed:
    sys.exit(1)
