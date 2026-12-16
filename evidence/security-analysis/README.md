# Security analysis evidence

All dates in filenames use UTC. Keep raw logs unchanged.

| File or directory | What it records |
|---|---|
| `inspection-20261215T224949Z.txt` | Student terminal recording with manual inventory and test work |
| `known_hosts` | Public SSH host keys used in the manual baseline checks |
| `regression-20261216T002348Z-11447/` | Eight saved hardened regression cases |
| `SHA256SUMS` | Review-time hashes of the fixed regression bundle and relevant source files |
| `ARTIFACT_INVENTORY.tsv` | Complete list of 43 tracked and non-ignored project artifacts and their roles |
| `review-checks.txt` | Recorded commands, stdout, stderr, and exit codes from the document review |

The [original team log](../test-run-20261215-093655.log) holds the broader baseline results. The [combined Security Analysis report](../../docs/SECURITY_ANALYSIS.md) contains the assessment, evidence references, setup procedure, demonstration plan, and submission review.

Its [command-output review](../../docs/SECURITY_ANALYSIS.md#command-and-output-review) walks through the manual checks and every regression case. The new inventory and review-check transcript are outside the original 26-file checksum manifest. The original manifest and raw test evidence were kept unchanged.

## Regression bundle

`results.tsv` has one result and exit code per case. The matching `.client.log` records SSH output. The `.server.log` records server events from the test's start second. Same-second cases may overlap in server log windows.

`environment.txt` records the UTC time and patched/hardened image IDs. `effective-config.txt` records `sshd -T` using the separate hardened configuration. `client-id.txt` identifies the disposable client. `cleanup.log` records its removal.

The recorded result was eight passes, no failures, and no errors. The last authorized login passed after the rejection cases. The final shell exit code was not supplied separately.

## Check the review-time hashes

From the repository root:

```bash
shasum -a 256 -c evidence/security-analysis/SHA256SUMS
```

The manifest excludes this index, itself, and the terminal recording, which may have still been open when reviewed. It covers the fixed regression files, original team log, hardening inputs, and regression script. It does not archive a Docker image or private key. A deliberate later source change will make its corresponding checksum differ.

These hashes were created after the run. They do not prove authorship or establish an independent timestamp. A terminal recording also does not prove whether commands were typed or pasted.
