# Report upload protocol

This protocol prepares a report for archival. It does not authorize or perform an upload by itself.

## Required sequence

1. Confirm the source report exists at the expected local path.
2. Record its exact byte size and calculate the full SHA-256 digest locally.
3. Confirm the repository is private and the upload target path does not already exist.
4. Upload the original file bytes without text conversion or newline normalization.
5. Read the uploaded file back from the private repository.
6. Decode the returned content and calculate SHA-256 again.
7. Accept the upload only when byte size and the full 64-character SHA-256 digest match.
8. Create a manifest containing the source and repository digests, file size, source environment, timestamps, and verification result.
9. Update the report index only after the report and manifest have both been verified.

## Authentication separation

ChatGPT's GitHub connection does not automatically provide credentials to Termux. A local Termux uploader must authenticate separately. Use a narrowly scoped GitHub fine-grained token restricted to this repository, with repository metadata read access and Contents read/write access. Enter credentials interactively; never hard-code tokens in scripts, reports, shell history, or repository files.

## Safety rules

- Do not upload unless the user explicitly requests it.
- Never overwrite an existing report path without explicit approval.
- Never delete the local source or temporary backup as part of upload.
- Do not claim success based only on an HTTP upload response; read-back SHA-256 verification is mandatory.
- If any step fails, stop and report the exact failed stage. Preserve source files and any partially uploaded objects for diagnosis.
