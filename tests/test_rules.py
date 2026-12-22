#!/usr/bin/env python3
"""Checks every YARA rule against made-up samples.

Each sample names the rules that must match it; no other rule may. A sample
with no rule named is one the rules matched before they were tuned, or could
be taken to match: a program that holds a key's header, a hash, source code,
a property list that is not a launchd job.

    pip install yara-x
    python3 tests/test_rules.py

With yara-python installed too, the same samples are run under classic YARA.

Nothing here is a real credential. Each one is drawn at random, in its
vendor's format, when the test runs; none is written out in this file.
"""
import json
import pathlib
import plistlib
import random
import string
import sys

RULES_DIR = pathlib.Path(__file__).resolve().parent.parent / "yara-rules"

rng = random.Random(20261222)
UPPER = string.ascii_uppercase + string.digits
ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"
URL64 = ALNUM + "-_"
HEX = "0123456789abcdef"
DIGITS = string.digits


def rnd(alphabet, n):
    return "".join(rng.choice(alphabet) for _ in range(n))


def pem(kind, before_body=""):
    head = "-----BEGIN " + kind + " PRIVATE KEY-----\n"
    body = "\n".join(rnd(B64, 70) for _ in range(5))
    return head + before_body + body + "\n-----END " + kind + " PRIVATE KEY-----\n"


def launchd_xml(job):
    return plistlib.dumps(job, fmt=plistlib.FMT_XML)


def launchd_binary(job):
    return plistlib.dumps(job, fmt=plistlib.FMT_BINARY)


SSH = "SSH_Private_Keys"
AWS = "AWS_Secrets"
GCP = "GCP_Service_Account_Keys"
K8S = "Kubernetes_Secrets"
ENV = "Env_Files_Credentials"
OKTA = "Okta_API_Tokens"
DUO = "Duo_Integration_Keys"
AZURE = "Azure_API_Keys"
GOOGLE = "Google_API_Keys"
SLACK = "Slack_API_Tokens"
GITHUB = "GitHub_Tokens"
GENERAL = "General_Credential_Theft"
LAUNCHD = "Suspicious_macOS_Launchd_Plist"

MACHO = b"\xcf\xfa\xed\xfe" + b"\x00" * 60  # how a program file starts

aws_id = "AKIA" + rnd(UPPER, 16)
aws_temp_id = "ASIA" + rnd(UPPER, 16)
aws_secret = rnd(B64, 40)
okta_token = "00" + rnd(URL64, 40)
duo_ikey = "DI" + rnd(UPPER, 18)
duo_skey = rnd(ALNUM, 40)
password = rnd(ALNUM, 12) + "7x"

service_account = json.dumps({
    "type": "service_account",
    "project_id": "example-project",
    "private_key_id": rnd(HEX, 40),
    "private_key": pem("").replace("  ", " "),
    "client_email": "builder@example-project.iam.gserviceaccount.com",
    "client_id": rnd(DIGITS, 21),
    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
}, indent=2)

SAMPLES = [
    # --- SSH private keys ---------------------------------------------------
    ("ssh: an OpenSSH key file", pem("OPENSSH"), {SSH}),
    ("ssh: an RSA key under a passphrase",
     pem("RSA", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC," + rnd(HEX, 32).upper() + "\n\n"), {SSH}),
    ("ssh: a key kept in JSON", json.dumps({"deploy": pem("EC")}), {SSH}),
    ("ssh: the header alone, as an SSH program holds it",
     MACHO + b"-----BEGIN OPENSSH PRIVATE KEY-----\x00-----END OPENSSH PRIVATE KEY-----\x00", set()),
    ("ssh: the header in a sentence",
     "A key file starts with -----BEGIN RSA PRIVATE KEY----- on a line of its own.\n", set()),

    # --- AWS ----------------------------------------------------------------
    ("aws: a credentials file",
     "[default]\naws_access_key_id = " + aws_id + "\naws_secret_access_key = " + aws_secret + "\n", {AWS, GENERAL}),
    ("aws: environment lines",
     "AWS_ACCESS_KEY_ID=" + aws_id + "\nAWS_SECRET_ACCESS_KEY=" + aws_secret + "\n", {AWS, ENV}),
    ("aws: temporary credentials as JSON",
     json.dumps({"Credentials": {"AccessKeyId": aws_temp_id, "SecretAccessKey": aws_secret,
                                 "Expiration": "2030-01-01T00:00:00Z"}}), {AWS, GENERAL}),
    ("aws: the secret before its id",
     "secret_access_key: \"" + aws_secret + "\"\naccess_key_id: \"" + aws_id + "\"\n", {AWS, GENERAL}),
    ("aws: an id next to a SHA-256", "object " + aws_id + " sha256 " + rnd(HEX, 64) + "\n", set()),
    ("aws: an id alone in a log line", "2030-01-01 denied for key " + aws_id + " from 192.0.2.1\n", set()),
    ("aws: an id, and 40 characters far from it",
     "key " + aws_id + "\n" + ("filler line\n" * 60) + "etag " + rnd(B64, 40) + "\n", set()),

    # --- GCP ----------------------------------------------------------------
    ("gcp: a service account key file", service_account, {GCP}),
    ("gcp: the field names in a client library",
     'FIELDS = ("private_key_id", "private_key", "client_email")\n'
     'AUTH_URI = "https://accounts.google.com/o/oauth2/auth"\n', set()),

    # --- Kubernetes ---------------------------------------------------------
    ("k8s: a Secret manifest",
     "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ntype: Opaque\ndata:\n  password: "
     + rnd(B64, 24) + "\n", {K8S, GENERAL}),
    ("k8s: a ConfigMap",
     "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\ndata:\n  mode: production\n", set()),
    ("k8s: a chart's template for a Secret",
     "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  password: {{ .Values.password | b64enc }}\n",
     set()),
    ("k8s: the words in a manual",
     "Set apiVersion: v1 and kind: Secret, then put each value under data: as base64.\n", set()),

    # --- Environment files --------------------------------------------------
    ("env: a .env file",
     "# database\nDB_HOST=localhost\nDB_PASSWORD=" + rnd(ALNUM, 16) + "\nSTRIPE_API_KEY=" + rnd(ALNUM, 24) + "\n",
     {ENV}),
    ("env: a first line with export and a quoted passphrase",
     'export APP_SECRET="correct horse battery staple"\n', {ENV}),
    ("env: a process's environment",
     b"PATH=/usr/bin:/bin\x00HOME=/root\x00VAULT_TOKEN=" + rnd(ALNUM, 26).encode() + b"\x00LANG=C\x00", {ENV}),
    ("env: variables, placeholders and templates",
     "TOKEN=$OTHER_TOKEN\nAPI_KEY=<your-api-key>\nSECRET_KEY=${SECRET_KEY}\nDB_PASSWORD=%(password)s\n"
     "API_TOKEN={{ api_token }}\n", set()),
    ("env: settings read in code",
     "SECRET_KEY = os.environ.get('SECRET_KEY')\nAPI_TOKEN = load_token(path)\nDB_PASSWORD = config['db']\n",
     set()),
    ("env: the name inside a log line",
     "2030-01-01 12:00:00 request failed: TOKEN=" + rnd(ALNUM, 12) + " retry in 5s\n", set()),
    ("env: a value too short to be a secret", "API_KEY=test\nTOKEN=none\n", set()),
    ("env: a format string in a program",
     MACHO + b"TOKEN=%@\x00API_KEY = %s\x00token = %{public}@\x00", set()),

    # --- Okta ---------------------------------------------------------------
    ("okta: the token as it is sent", "Authorization: SSWS " + okta_token + "\n", {OKTA}),
    ("okta: a settings file",
     "OKTA_ORG_URL=https://dev-000000.okta.com\nOKTA_API_TOKEN=" + okta_token + "\n", {OKTA, ENV}),
    ("okta: the token alone, nothing names Okta", "session " + okta_token + "\n", set()),
    ("okta: a hash that starts with 00 in a file that names Okta",
     "okta-verify.pkg sha256 00" + rnd(HEX, 62) + "\n", set()),
    ("okta: a long run of the same characters", "okta moduli " + "00" + rnd(ALNUM, 300) + "\n", set()),
    ("okta: the same bytes in a program", MACHO + b"okta\x00" + okta_token.encode() + b"\x00", set()),

    # --- Duo ----------------------------------------------------------------
    ("duo: a configuration file",
     "[duo]\nikey = " + duo_ikey + "\nskey = " + duo_skey + "\nhost = api-" + rnd(HEX, 8) + ".duosecurity.com\n",
     {DUO}),
    ("duo: the keys under their long names",
     "integration_key: " + duo_ikey + "\nsecret_key: " + duo_skey + "\n", {DUO, GENERAL}),
    ("duo: 20 capitals that start with DI, alone", "build " + duo_ikey + " done\n", set()),
    ("duo: the same in a program", MACHO + b"ikey\x00" + duo_ikey.encode() + b"\x00", set()),

    # --- Other vendors' formats ---------------------------------------------
    ("azure: an API key", "apikey:primary" + rnd(HEX, 32) + "\n", {AZURE, GENERAL}),
    ("google: an API key", "maps " + "AI" + "za" + rnd(URL64, 35) + "\n", {GOOGLE}),
    ("slack: a bot token",
     "bot " + "xo" + "xb-" + rnd(DIGITS, 12) + "-" + rnd(DIGITS, 12) + "-" + rnd(ALNUM, 24) + "\n", {SLACK}),
    ("slack: a webhook address",
     "hook https://hooks.slack" + ".com/services/T" + rnd(UPPER, 8) + "/B" + rnd(UPPER, 8) + "/" + rnd(ALNUM, 24)
     + "\n", {SLACK}),
    ("github: a personal access token", "remote " + "gh" + "p_" + rnd(ALNUM, 36) + "\n", {GITHUB}),
    ("github: a token in a remote's address",
     "url = https://" + "gh" + "s_" + rnd(ALNUM, 36) + "@github.com/example/repo.git\n", {GITHUB}),
    ("github: the same letters inside a longer name in a program",
     MACHO + b"_sym_tbl" + ("gh" + "s_" + rnd(ALNUM, 36)).encode() + b"Ev\x00", set()),

    # --- General ------------------------------------------------------------
    ("general: YAML settings", "database:\n  user: app\n  password: " + password + "\n", {GENERAL}),
    ("general: JSON settings", json.dumps({"client_id": "app", "client_secret": rnd(ALNUM, 32)}), {GENERAL}),
    ("general: a command line in a shell history",
     "mysql -u root --password=" + password + " -h db1\n", {GENERAL}),
    ("general: type declarations",
     "interface Login {\n  username: string;\n  password: string;\n  token: string | null;\n}\n", set()),
    ("general: values passed on in code",
     "const body = {\n  password: this.state.password,\n  token: accessTokenValue,\n};\n"
     "client.login(username=name, password=user_password)\n", set()),
    ("general: values read in code",
     "password = getpass.getpass('Password: ')\ntoken = request.headers.get('X-Token')\n", set()),
    ("general: format strings",
     'log.debug("token=%s", token)\nprint(f"password={password}")\necho "secret: $SECRET"\n', set()),
    ("general: names that are no credential",
     "key=value\nusername=administrator\nmonkey: bananas-and-more\nkeyboard: us-international\n", set()),
    ("general: the same text in a program", MACHO + b"password=" + password.encode() + b"\n", set()),

    # --- launchd property lists ---------------------------------------------
    ("launchd: a program in a hidden folder of /Users/Shared",
     launchd_xml({"Label": "com.example.updater",
                  "ProgramArguments": ["/Users/Shared/.cache-example/updater", "--background"],
                  "RunAtLoad": True}), {LAUNCHD}),
    ("launchd: a shell that runs curl",
     launchd_xml({"Label": "com.example.check",
                  "ProgramArguments": ["/bin/sh", "-c", "/usr/bin/curl -s http://localhost/health"],
                  "StartInterval": 300}), {LAUNCHD}),
    ("launchd: a binary plist that runs a bash script",
     launchd_binary({"Label": "com.example.sync",
                     "ProgramArguments": ["/bin/bash", "-c", "/Library/Example/sync"],
                     "RunAtLoad": True}), {LAUNCHD}),
    ("launchd: a binary plist whose Program is in /private/tmp",
     launchd_binary({"Label": "com.example.agent", "Program": "/private/tmp/agent", "KeepAlive": True}),
     {LAUNCHD}),
    ("launchd: a job that loads another with launchctl",
     launchd_xml({"Label": "com.example.loader",
                  "ProgramArguments": ["launchctl", "load", "/Library/LaunchDaemons/com.example.other.plist"],
                  "RunAtLoad": True}), {LAUNCHD}),
    ("launchd: the well-known maxfiles setting",
     launchd_xml({"Label": "limit.maxfiles",
                  "ProgramArguments": ["launchctl", "limit", "maxfiles", "65536", "524288"],
                  "RunAtLoad": True, "ServiceIPC": False}), set()),
    ("launchd: a job that starts an application's helper",
     launchd_xml({"Label": "com.example.helper",
                  "ProgramArguments": ["/Applications/Example.app/Contents/MacOS/helper", "--refresh", "--evaluate"],
                  "KeepAlive": True, "StandardOutPath": "/dev/null"}), set()),
    ("launchd: an application's Info.plist",
     launchd_xml({"CFBundleExecutable": "Example", "CFBundleIdentifier": "com.example.app",
                  "NSAppleScriptEnabled": True, "ProgramUsage": "curl bash python"}), set()),
    ("launchd: the same words in a program",
     MACHO + b"bplist00\x00Label\x00ProgramArguments\x00RunAtLoad\x00/bin/sh\x00curl\x00/Users/Shared/\x00",
     set()),
    ("launchd: the same words in a log",
     "<plist version=\"1.0\"> was read; Program started: /bin/sh -c curl\n" * 3, set()),

    # --- Nothing ------------------------------------------------------------
    ("nothing: plain text", "Rotate every password, token and key after an incident.\n", set()),
]


def sources():
    return sorted(RULES_DIR.rglob("*.yar"))


def engine_yara_x():
    import yara_x
    compiler = yara_x.Compiler()
    for path in sources():
        compiler.add_source(path.read_text(), origin=str(path))
    rules = compiler.build()
    scanner = yara_x.Scanner(rules)
    return lambda data: {r.identifier for r in scanner.scan(data).matching_rules}


def engine_yara():
    import yara
    rules = yara.compile(filepaths={str(i): str(p) for i, p in enumerate(sources())})
    return lambda data: {m.rule for m in rules.match(data=data)}


def main():
    engines = []
    for name, make in (("yara-x", engine_yara_x), ("yara", engine_yara)):
        try:
            engines.append((name, make()))
        except ImportError:
            print(f"{name}: not installed, left out")
    if not engines:
        print("no YARA engine: pip install yara-x")
        return 2
    failed = 0
    for name, scan in engines:
        wrong = 0
        for title, data, want in SAMPLES:
            if isinstance(data, str):
                data = data.encode()
            got = scan(data)
            if got != want:
                wrong += 1
                print(f"FAIL {name}: {title}\n     matched {sorted(got) or 'nothing'}, expected {sorted(want) or 'nothing'}")
        print(f"{name}: {len(SAMPLES) - wrong} of {len(SAMPLES)} samples as expected")
        failed += wrong
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
