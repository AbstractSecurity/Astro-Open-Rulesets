rule Suspicious_macOS_Launchd_Plist
{
  meta:
    description = "Detects suspicious macOS LaunchAgent/LaunchDaemon plist files with signs of persistence or execution"
    author = "Abstract Security ASTRO - Justin Borland"
    date = "2025-06-24"
    modified = "2026-12-22"
    severity = "medium"

  strings:
    // plist identification: XML (the tag is near the start), or binary
    $plist_tag = "<plist" ascii
    $bplist = "bplist00"

    // A launchd job: its label, and the program it starts. A binary plist
    // keeps a short key behind one byte that gives its length (0x55: five
    // characters, 0x57: seven), so "Program" is not matched inside
    // "ProgramArguments" or any other word.
    $job_label_xml = "<key>Label</key>" ascii
    $job_label_bin = { 55 4C 61 62 65 6C }
    $job_program_args = "ProgramArguments" ascii
    $job_program_xml = "<key>Program</key>" ascii
    $job_program_bin = { 57 50 72 6F 67 72 61 6D }

    // Suspicious command keywords. Each is a word of its own: no small
    // letter before or after it (in a binary plist a capital letter or a
    // sign is the next string's length byte), so "eval" is not matched in
    // "evaluation", or "sh" in "Shared" and "refresh".
    $suspicious_cmd_networksetup1 = "networksetup -setwebproxy" ascii
    $suspicious_cmd_networksetup2 = "networksetup -setsecurewebproxy" ascii
    $suspicious_cmd_tool = /(^|[^a-z])(curl|wget|osascript|base64|eval|bash|zsh)([^a-z]|$)/ ascii
    $suspicious_cmd_python = "python" ascii
    // sh as a program: /bin/sh, or the argument "sh"
    $suspicious_cmd_sh = /(\/|>)sh([^a-z]|$)/ ascii
    // launchctl that starts, stops or changes a job. "launchctl limit" (the
    // well-known maxfiles setting) is not one of them. The arguments are
    // side by side in one string, or one <string> each, or in a binary plist
    // one length byte apart.
    $suspicious_cmd_launchctl = /launchctl(\s+|<\/string>\s*<string>|[\x51-\x5f])(load|unload|bootstrap|bootout|submit|remove|asuser|kickstart|setenv)([^a-z]|$)/ ascii

    // Suspicious file paths
    $suspicious_path_dot_hidden = "/Library/.cache/" ascii
    $suspicious_path_tmp = "/private/tmp/" ascii
    $suspicious_path_shared = "/Users/Shared/" ascii
    $suspicious_path_var_tmp = "/var/tmp/" ascii

  condition:
    // Must be a launchd job's plist (XML or binary) and not a file that only
    // holds the same words: a program, a log, a database
    filesize < 1MB and
    (
      ($plist_tag in (0..1024) and $job_label_xml and ($job_program_args or $job_program_xml)) or
      ($bplist at 0 and $job_label_bin and ($job_program_args or $job_program_bin))
    ) and

    // Must have suspicious command or suspicious path indicator
    (
      any of ($suspicious_cmd_*) or
      any of ($suspicious_path_*)
    )
}
