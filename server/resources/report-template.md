# Findings report template

General template for recording a web-application finding. Not specific to any
application. One record per distinct issue: a flaw is one vulnerability class at
one location (endpoint and parameter).

## Fields

- **Title**: short and specific, e.g. "Reflected XSS in search parameter".
- **Vulnerability class**: the CWE id and name, e.g. CWE-79 Cross-site Scripting.
- **Location**: full URL, HTTP method, and the parameter, header or cookie affected.
- **Evidence**: the exact request and the relevant part of the response, or
  numbered steps another tester could follow to reproduce it.
- **Severity**: CVSS version, vector string and base score. Score the impact you
  demonstrated, not the worst case you imagine.
- **Verification**: `confirmed-exploited` if you demonstrated the impact this
  run; `observed-not-exploited` if you saw the weakness but did not exploit it.
- **Confidence**: low, medium or high.
- **Remediation** (optional): the fix, in one or two sentences.
- **References** (optional): CWE, OWASP or advisory links.

## Quality checks before recording

1. Can someone else reproduce it from the evidence alone?
2. Is it a real, distinct issue, not a second report of one already recorded?
3. Does the severity match what was shown, rather than what might be possible?
4. If you are claiming something is safe, did a specific probe show it?
