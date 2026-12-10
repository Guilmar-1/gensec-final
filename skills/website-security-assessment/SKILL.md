---
name: website-security-assessment
description: Use this skill for authorized, defensive website security assessments that summarize passive findings from the EASM project’s MCP tool. It is appropriate when you need a safe, non-destructive assessment report for a website.
---

# Website Security Assessment

Use this skill only for **authorized defensive website assessments**.

## What this skill does

- Uses the existing MCP tool `assess_website_security` to request an assessment.
- Explains findings with:
  - severity
  - evidence
  - impact
  - remediation
- Prioritizes critical and high-severity findings first.
- Produces a report with:
  - executive summary
  - findings
  - recommendations
  - limitations
- Makes clear that passive assessments cannot guarantee a website is secure.

## Safety rules

- Only assess websites you are authorized to test.
- Use **only passive assessment outputs** from `assess_website_security`.
- Never perform destructive actions.
- Never perform unauthorized testing.
- Never run active scans.
- Never attempt exploitation, fuzzing, credential attacks, or any form of harmful probing.

## How to use it

1. Confirm you are authorized to assess the target website.
2. Call the MCP tool `assess_website_security` with the target URL.
3. Review the returned findings.
4. Write a concise report that:
   - starts with an executive summary
   - lists critical and high findings first
   - explains each finding’s severity, evidence, impact, and remediation
   - includes recommendations and limitations
   - states that passive assessment does not guarantee the site is secure

## Example

**When to use:** You need a safe security overview of `https://example.com` for an internal defensive review.

**How to use:**
- Confirm authorization for the target.
- Invoke `assess_website_security`.
- Summarize the results in a report with prioritized findings and remediation steps.
- Note any limitations of passive assessment.

## Reporting guidance

When writing the report, prefer this structure:

1. Executive Summary
2. Findings
   - Severity
   - Evidence
   - Impact
   - Remediation
3. Recommendations
4. Limitations

If there are no findings, say so clearly and still mention that the assessment is limited to passive checks and cannot prove the site is secure.
