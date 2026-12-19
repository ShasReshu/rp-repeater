# Security policy

## Authorized use only

`rp` is a security testing tool. Use it **only** against systems you own or have
explicit, written permission to test (for example, within the scope of a bug
bounty program or a signed engagement). You are responsible for complying with
the law and with the scope rules of your target. The authors accept no liability
for misuse or damage.

## Reporting a vulnerability in rp itself

If you find a security issue in the tool (for example, a way for a crafted
response or request file to execute code, escape the `--save-dir` directory or
leak credentials unintentionally), please report it privately using GitHub's
**Security → Report a vulnerability** (Security Advisory) on the repository,
instead of opening a public issue.

Please include:

- the affected version (`rp --version`);
- a minimal reproduction (a raw response or request file is enough);
- the impact you expect.

## Handling sensitive data

- Saved responses and `.req` files can contain session cookies, tokens and PII.
  Treat `--save-dir` output as sensitive and never attach real client data to
  public issues.
- `--pre-cookies` and `--follow` intentionally move cookies between requests in
  the same run; review the raw files you feed to the tool.
