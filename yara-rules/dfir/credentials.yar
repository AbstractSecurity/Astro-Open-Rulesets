/*
    Credentials at rest, for DFIR: what was on a system that an intruder could
    have read, and so what to rotate.

    The rules are written to match the credential and not text that looks
    like one:

      - A token in a vendor's format is matched whole. What comes before and
        after it must not be a character of the token, so a longer run of the
        same characters (a hash, a certificate, base64 data) does not match.
      - A format that says little on its own (Okta, Duo) needs its vendor's
        context in the same file.
      - The two general rules (Env_Files_Credentials, General_Credential_Theft)
        match an assignment whose value can be a secret: eight characters or
        more, and not a variable, a placeholder, a format string or a call.
      - General_Credential_Theft, and the context forms of the Okta and Duo
        rules, read text files only: under 5 MB, no NUL byte in the first 256
        bytes. Program files, databases, logs in a binary format and memory
        hold thousands of strings shaped like "token=..." that are no
        credential.

    `severity` says how much a match means on its own:
      medium   a credential in a vendor's format
      low      the general rules, and kinds that most systems hold (an SSH
               host key, a Google API key built into a program)
    None of these rules is a sign of an attack by itself.
*/

rule SSH_Private_Keys {
    meta:
        description = "Detects SSH private keys in files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://www.rfc-editor.org/rfc/rfc7468.html"
        severity = "low"
    strings:
        // The header and the key under it. The header alone is a string that
        // every SSH program and library holds. The line break can be a real
        // one or, for a key kept in JSON or YAML, the two characters \n.
        $private_key = /-----BEGIN (OPENSSH|RSA|DSA|EC) PRIVATE KEY-----(\r?\n|\\n)(Proc-Type: [^\r\n]{1,40}\r?\nDEK-Info: [^\r\n]{1,80}\r?\n\r?\n)?[A-Za-z0-9+\/]{40}/
    condition:
        $private_key
}

rule AWS_Secrets {
    meta:
        description = "Detects AWS credentials in files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://github.com/awslabs/git-secrets"
        severity = "medium"
    strings:
        // An access key id and, within 512 bytes after it, a secret access
        // key: 40 characters of base64, no more and no fewer.
        $aws_key_pair = /\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b[^\x00]{0,512}[^A-Za-z0-9\/+][A-Za-z0-9\/+]{40}([^A-Za-z0-9\/+=]|$)/
        // A secret access key under its name, wherever its id is.
        $aws_named_secret = /(aws_?secret_?(access_?)?key|secret_?access_?key)["']?[ \t]*[=:][ \t]*["']?[A-Za-z0-9\/+]{40}([^A-Za-z0-9\/+=]|$)/ nocase
    condition:
        any of them
}

rule GCP_Service_Account_Keys {
    meta:
        description = "Detects GCP service account JSON key files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://cloud.google.com/iam/docs/creating-managing-service-account-keys"
        severity = "medium"
    strings:
        // The key itself, and one of the two fields that say whose it is.
        // The field names alone are in every Google client library.
        $private_key = /"private_key"\s*:\s*"-----BEGIN (RSA )?PRIVATE KEY-----/
        $type_service_account = /"type"\s*:\s*"service_account"/
        $client_email = /"client_email"\s*:\s*"[^"\s]{1,128}\.gserviceaccount\.com"/
    condition:
        $private_key and ($type_service_account or $client_email)
}

rule Kubernetes_Secrets {
    meta:
        description = "Detects Kubernetes secrets in configuration files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://kubernetes.io/docs/concepts/configuration/secret/"
        severity = "low"
    strings:
        $k8s_api_version = "apiVersion: v1"
        // "kind: Secret" as a line of its own, and a data block with a key
        // that has a value (not a template's {{ ... }}).
        $k8s_kind_secret = /(^|[\r\n])kind:[ \t]*["']?Secret["']?[ \t]*([\r\n]|$)/
        $k8s_data = /(^|[\r\n])(data|stringData):[ \t]*\r?\n[ \t]+["']?[A-Za-z0-9_.\-]{1,253}["']?:[ \t]*[^\s{]/
    condition:
        filesize < 5MB and all of them
}

rule Env_Files_Credentials {
    meta:
        description = "Detects sensitive environment variables typically found in .env files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
        severity = "low"

    strings:
        // NAME=value as a line of its own (.env, a shell profile), or between
        // the NUL bytes of a process's environment. The name is in capitals
        // and holds one of the words; the value is quoted, or runs to the end
        // of the line, is 8 characters or more and does not start as a
        // variable ($), a placeholder (<), a template ({ or %) or hold a call.
        $assignment = /(^|[\r\n\x00])[ \t]*(export[ \t]+)?[A-Z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*[ \t]*=[ \t]*("[^"\x00-\x1f$<{%][^"\x00-\x1f]{7,}"|'[^'\x00-\x1f$<{%][^'\x00-\x1f]{7,}'|[^\x00-\x20\x7f-\xff"'$<{%()\[\]][^\x00-\x20\x7f-\xff"'()\[\]]{7,}[ \t]*([\r\n\x00]|$))/
    condition:
        $assignment
}

rule Okta_API_Tokens {
    meta:
        description = "Detects Okta API tokens in files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://devforum.okta.com/t/api-token-length/5519/3"
        severity = "medium"
    strings:
        // The token as it is sent: "Authorization: SSWS 00..."
        $okta_ssws_token = /SSWS[ \t]+00[A-Za-z0-9_\-]{40}([^A-Za-z0-9_\-+\/=]|$)/
        // The token alone is 42 characters that start with 00, which hashes,
        // key material and base64 hold too: it counts in a text file that
        // names Okta.
        $okta_api_token = /(^|[^A-Za-z0-9_\-+\/])00[A-Za-z0-9_\-]{40}([^A-Za-z0-9_\-+\/=]|$)/
        $okta_name = "okta" nocase
    condition:
        $okta_ssws_token or
        (
            filesize < 5MB and $okta_api_token and $okta_name and
            not for any i in (0..255) : (uint8(i) == 0)
        )
}

rule Duo_Integration_Keys {
    meta:
        description = "Detects Duo integration keys in files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://duo.com/docs/adminapi"
        severity = "medium"
    strings:
        $duo_integration_key = /\bDI[0-9A-Z]{18}\b/
        // What a Duo configuration holds next to the key: the API host, or
        // the names the keys are kept under.
        $duo_api_host = /api-[0-9a-f]{8}\.duosecurity\.com/ nocase
        $duo_key_name = /(^|[^A-Za-z0-9])(ikey|skey|integration[_ ]?key)[^A-Za-z0-9]/ nocase
    condition:
        $duo_integration_key and
        (
            $duo_api_host or
            (
                filesize < 5MB and $duo_key_name and
                not for any i in (0..255) : (uint8(i) == 0)
            )
        )
}

rule Azure_API_Keys {
    meta:
        description = "Detects Azure API keys and tokens"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://learn.microsoft.com/en-us/purview/sit-defn-azure-cognitive-search-api-key"
        severity = "medium"
    strings:
        // 32 hexadecimal characters after "apikey:" and one or more word
        // characters, written as four runs of eight. As [a-fA-F0-9]{32},
        // YARA-X (1.25.0) never matches it: a counted run of more than eight
        // right after an open run of characters it shares is lost. YARA
        // matches both forms alike.
        $azure_subscription_key = /apikey:\w+[a-fA-F0-9]{8}[a-fA-F0-9]{8}[a-fA-F0-9]{8}[a-fA-F0-9]{8}/
    condition:
        $azure_subscription_key
}

rule Google_API_Keys {
    meta:
        description = "Detects Google API keys in files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        reference_0 = "https://cloud.google.com/docs/authentication/api-keys"
        reference_1 = "https://github.com/odomojuli/regextokens"
        severity = "low"
    strings:
        $google_api_key = /AIza[0-9A-Za-z\-_]{35}/
    condition:
        $google_api_key
}

rule Slack_API_Tokens {
    meta:
        description = "Detects Slack API tokens in files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        reference = "https://api.slack.com/authentication/token-types"
        severity = "medium"
    strings:
        $slack_bot_token = /xoxb-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}/
        $slack_user_token = /xoxp-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}/
        $slack_app_token = /xapp-[A-Za-z0-9\-_]{32}/
        $slack_legacy_token = /xoxs-[A-Za-z0-9\-_]{32}/
        $slack_webhook_url = /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9\-_]+\/[A-Za-z0-9\-_]+\/[A-Za-z0-9\-_]+/
    condition:
        any of them
}

rule GitHub_Tokens {
    meta:
        description = "Detects GitHub personal access tokens in files"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        reference = "https://github.blog/engineering/behind-githubs-new-authentication-token-formats"
        severity = "medium"
    strings:
        // The prefix starts the token: after a letter, a digit or _ it is
        // the middle of a longer name (a symbol in a program).
        $github_token = /(^|[^A-Za-z0-9_])(ghp|gho|ghu|ghs|ghr|ghv)_[A-Za-z0-9]{36}/
    condition:
        $github_token
}

rule General_Credential_Theft {
    meta:
        description = "Detects general patterns of credential theft from multiple sources"
        author = "Abstract Security ASTRO - Justin Borland"
        date = "2025-01-01"
        modified = "2026-12-22"
        severity = "low"
    strings:
        // A password, secret, token or key under its name, in a configuration
        // file or a script: name, = or :, and a value that is quoted with no
        // space in it, or runs to the end of the line. The value is 8
        // characters or more and does not start as a variable ($), a
        // placeholder (<), a template ({ or %) or hold a call.
        $assignment = /([Pp]ass(word|wd|phrase)|[Ss]ecret([_\-]?[Kk]ey)?|[Tt]oken|([Aa]pi|[Aa]ccess|[Aa]uth|[Pp]rivate)[_\-]?[Kk]ey)["']?[ \t]*[=:][ \t]*(["'][^"'\x00-\x20$<{%][^"'\x00-\x20]{7,}["']|[^\x00-\x20\x7f-\xff"'$<{%()\[\],;][^\x00-\x20\x7f-\xff"'()\[\],;]{7,}[ \t]*([\r\n]|$))/
        // The same in a command line (--password=...): no space round the =,
        // and the value ends at the next space.
        $argument = /([Pp]ass(word|wd|phrase)|[Ss]ecret([_\-]?[Kk]ey)?|[Tt]oken|([Aa]pi|[Aa]ccess|[Aa]uth|[Pp]rivate)[_\-]?[Kk]ey)=[^\x00-\x20\x7f-\xff"'$<{%()\[\],;][^\x00-\x20\x7f-\xff"'()\[\],;]{7,}(\s|$)/
    condition:
        filesize < 5MB and any of them and
        not for any i in (0..255) : (uint8(i) == 0)
}
