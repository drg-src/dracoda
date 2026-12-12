# Security policy

## Reporting a vulnerability in this tool
If you find a security issue in dracoda itself (in the code, the formats or the documents), please report it
privately by email to contact@drg-src.dev rather than opening a public issue. Please include what you did, what you
expected, and what happened, and the output of `dracoda --version`. We aim to acknowledge within a reasonable time
and to credit reporters who want it.

Never send a share, a key, a keyset you use, or a sealed file of real data, in a report or anywhere else. To show a
problem, make a throwaway keyset with `init` (or use the published test files under `tests/golden/`, which are
test data only) and send that.

## Scope
In scope:

- anything that lets fewer than k shares learn the key or open a sealed file
- a sealed file, share or keyset that dracoda accepts after it was changed
- a key, share or plaintext that reaches a log, an error message, standard error, a file it did not name, or a core
  dump
- a recovery that refuses or fails although k good shares and the sealed file are there
- a valid release signature on files that were not published
- a claim in the README that the code does not keep

Known limits are listed in the README under "What it does not do (read before use)". They include the copies the
operating system makes (swap, hibernation, pipes, terminal scrollback) and the lack of an outside cryptographic
review. A report that shows one of them is worse than the README says is in scope.

## Systems that are not yours
dracoda works only on files you give it and sends nothing over a network. If it helps you notice a problem on a
system that is not yours, do not probe, access or modify it. Tell the owner, or report it through the vendor's
security contact or your national CERT/CSIRT, and give them reasonable time to act before any public discussion.

## What a release's signature does and does not show
`SHA256SUMS` is signed with the release key (Ed25519, ssh signature, namespace dracoda-release@drg-src.dev).
README.md "Check a download" shows how to check it. Take `allowed_signers` from
https://drg-src.dev/dracoda/allowed_signers, never from the same download or the repository, and check that
`ssh-keygen -Y verify` names the release key `SHA256:s+mi1MTTf8D4XoKMCZY/na1PODDhsNttdgRjOxT0AgM`, the same as in
README.md. A good signature shows that the checksums were signed with that key. It does not show that the code is
free of bugs, that you can rebuild it byte for byte, or that the build computer was clean. A revoked key and its
replacement are announced on drg-src.dev and in this file; trust a new key only when both places show the same one.
