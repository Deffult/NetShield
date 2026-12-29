# Secret scanning

`scripts/scan_secrets.py` fails the build if a credential-looking string reaches the repository. CI runs it on every
push, and the test suite asserts its corpus in both directions.

## Why it is built around a two-sided corpus

A secret scanner that only has tests for things it must catch will eventually be muted by the team, because it also
flags hashes, placeholders and test fixtures. One that only has tests for quiet files passes by catching nothing. So
`scripts/secret_corpus/manifest.json` holds two sets, and both are asserted:

* **`must_catch`** - files that must produce the rules named for them: an AWS key id and secret, a private key block, a
  GitHub token, a Slack token, a Google API key, a JWT, credentials in a URL, and credential-shaped assignments in
  Python and YAML.
* **`must_not_flag`** - files that must produce nothing: SHA-256 digests and git hashes, placeholders (`***redacted***`,
  `your-token-here`, `changeme`), a sealed `enc:v1:` value, URLs without credentials, a JS object that merely mentions a
  token, long hyphenated identifiers, and a test password marked with the allowlist marker.

`test_the_corpus_passes_in_both_directions_and_is_not_empty` refuses a thin corpus, so the gate cannot be satisfied by
deleting the hard cases.

## What a finding looks like

```
backend/app/example.py:42: a credential assigned to a literal (credential_assignment) a8f5************
```

The value is **masked, always**. A finding that echoes the credential into a CI log turns a caught leak into a permanent
one, so the scanner reports the file, the line, the rule and four leading characters, and a test asserts the raw value
never appears in the output.

## Allowlisting

A line may end with `# pragma: allowlist secret` to say "this looks like a credential and it is a test fixture":

```python
ADMIN_PASSWORD = "correct-horse-battery-9"  # pragma: allowlist secret (a test fixture, not a real credential)
```

The marker is visible in review, which is the point: ignoring a hit is a decision someone made in a diff, not a silent
default. A test asserts that the same line *without* the marker is still caught, so the marker is what suppressed it.

## What it does not do

* **No bare entropy scanning.** Random-looking hex is everywhere in this repository on purpose (SHA-256 pins in the corpus
  manifest, hashes in the SBOM, test vectors). Entropy is consulted only *inside* a credential-shaped assignment, where
  the shape has already narrowed it. The cost is that a bare high-entropy string assigned to a variable the rules do not
  name is not caught.
* **No history scanning.** It scans the working tree, so a secret that was committed and then deleted is not reported.
  Removing it from history is a separate, deliberate operation.
* **No verification against the provider.** It does not call AWS or GitHub to ask whether a key is live; it reports shape,
  not validity.
* **Rules are a finite list.** A credential format nobody has added a rule for is not caught. The list is in
  `scripts/scan_secrets.py` and adding one means adding a `must_catch` fixture with it.
