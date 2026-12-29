# Test vectors and caching

`fetch-data` makes the requested sources available before the run. For each source the action
checks whether the data directory already holds exactly the version the installed tool pins:

1. **present**: already current (a persistent `PKCS11_CHECK_DATA_DIR` on a self-hosted runner,
   or a second call in the same job). Nothing is downloaded.
2. **restored**: one `actions/cache` entry per source, keyed on OS, source and the tool's pin for it.
3. **fetched**: downloaded (with retries), then saved to the cache for later runs.

A new pkcs11-check release that moves a pin changes that source's key, so stale vectors are never used.
No cache step is needed in your workflow. If a requested source is not visible to the run, the
summary says so.

A restored entry is verified against the tree record its fetch wrote next to it; an entry that
fails verification is refetched, loudly — a `::warning::` names the source. Cache entries are
immutable once saved, so a failing entry cannot be replaced automatically: it refetches every run
until the entry is deleted manually with the `gh cache delete <key>` command from the warning.
This fail-safe loop is deliberate — a bad entry never silently poisons a run.
A present source is verified before any fetch when the fetch runs (quiet refetch on
failure); it is not re-checked when the whole plan is `present`.

Threat model: verification stops accidental corruption, partial or mixed restores, pre-record
entries, and naive tampering. It does not stop a record-aware cache poisoner: whoever can save
under the key can recompute the record to match a tampered tree.
