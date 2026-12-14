# Cybersoft Shield 4.12.0

## Webshell, backdoor and malware indicators

The VA scanner now has a dedicated malware-indicator engine, shared by the
desktop ZIP/source audit and the online source scan.

- **PHP webshells:** request-controlled `eval`/`assert`, encoded payload
  execution, shell commands from request data, request-controlled
  `include`/`require`, and `preg_replace` with the `/e` modifier.
- **JSP, ASP and JavaScript webshells:** runtime execution of request
  parameters, ASP evaluation of request data, and obfuscated `eval(atob(...))`.
- **Known families:** FilesMan, WSO, c99shell, r57shell, b374k, phpspy.
- **Backdoors:** reverse-shell one-liners (`/dev/tcp`, `nc -e`), encoded
  PowerShell commands, and the EICAR antivirus test signature.
- **Filenames:** common webshell names such as `shell.php` or `wso.php` are
  listed as review leads.

Findings never include the matched source line or a credential; only the file,
line number and rule. Rules run in every source profile, including Basic.

## Remote webshell exposure in Deep scans

A Deep web scan now probes a short list of common shell paths and reports a
**critical** finding only when the response body carries a known webshell
marker. It fetches pages read-only: nothing is uploaded, executed or changed.

## Webroot Guard rules

The local webroot agent gained the same JSP, ASP, `include`, `/e` modifier,
reverse-shell, encoded PowerShell and EICAR checks.

## Limits

- Static indicators can produce false positives and miss novel or heavily
  obfuscated malware.
- The remote check only catches shells served at common names and with a
  recognisable marker; a renamed, silent shell needs a file-level scan.
- ClamAV remains optional and is used only by the online file-scan tool.
