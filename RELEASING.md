# Releasing Permtrail (and minting a DOI)

This is the runbook for cutting a release and getting a citable, archived DOI for
it. Everything Permtrail needs is already in the repository; the steps below are
the parts only a human with the accounts can do.

## 1. Cut the release

1. Bump the version in **`pyproject.toml`** (`project.version`) and
   **`src/permtrail/__init__.py`**, and update the version line in
   **`CITATION.cff`** (also `date-released`) and **`.zenodo.json`**. Set `PERMTRAIL` in
   **`space/worker.js`** to the same version.
2. Move the `## [Unreleased]` block in **`CHANGELOG.md`** under a new
   `## [x.y.z] — YYYY-MM-DD` heading, and add the compare/tag links at the bottom.
3. Commit, then tag and push:

   ```bash
   git tag -a v0.2.0 -m "Permtrail 0.2.0"
   git push origin v0.2.0
   ```

   The tag push triggers **`.github/workflows/release.yml`**, which builds the
   sdist + wheel, verifies the built wheel runs a full **offline** scan, checks
   the tag matches the `pyproject` version, publishes to PyPI via Trusted
   Publishing, pushes the container image to `ghcr.io/mk12002/permtrail`,
   and creates the GitHub release with the text from `CHANGELOG.md`, the files and
   their signed provenance. (One-time setup: register the trusted publisher at
   <https://pypi.org/manage/project/permtrail/settings/publishing/>.)

4. On GitHub, open the new release and check it. The first listing in the Marketplace is
   done here: **Edit → Publish this Action to the GitHub Marketplace**.

## 2. Archive it on Zenodo and get a DOI

This is the single highest-leverage step for making the project citable.

1. Sign in at <https://zenodo.org> with GitHub.
2. **Settings → GitHub**, find `mk12002/permtrail`, and flip the switch **On**.
   (Zenodo only sees releases created *after* the switch is on — so do this
   before step 1.4, or cut a fresh release afterwards.)
3. The workflow publishes the GitHub release. Zenodo receives the webhook, archives the release
   tarball, reads **`.zenodo.json`** / **`CITATION.cff`** for metadata, and mints
   a DOI automatically.
4. Zenodo issues **two** DOIs: a *version* DOI (this release) and a *concept* DOI
   (always resolves to the latest). Use the **concept DOI** in the README badge.

## 3. Add the DOI badge to the README

Once Zenodo shows the record, copy the badge Markdown from the Zenodo record page,
or fill in the concept DOI here and paste it under the other badges at the top of
`README.md`:

```markdown
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.XXXXXXX.svg)](https://doi.org/10.5281/zenodo.XXXXXXX)
```

Then update `CITATION.cff` with the same concept DOI:

```yaml
doi: "10.5281/zenodo.XXXXXXX"
```

After that you can legitimately cite:

> Kumar, M. *Permtrail: a Kubernetes RBAC and pod-security attack-path analyzer*
> (v0.1.0). Zenodo. https://doi.org/10.5281/zenodo.XXXXXXX

## 4. Update the browser demo

Once the new version is on PyPI, upload the files in `space/` to
<https://huggingface.co/spaces/mk12002/permtrail>. The page installs that exact
version, so uploading before PyPI has it breaks the demo.

## Checklist

- [ ] Version bumped in `pyproject.toml`, `src/permtrail/__init__.py`, `CITATION.cff`, `.zenodo.json`
- [ ] `CHANGELOG.md` section dated and link-referenced
- [ ] `pytest`, `ruff check .`, `mypy src/permtrail` all clean
- [ ] Tag pushed; `release.yml` green; package on PyPI
- [ ] GitHub Release published (Zenodo switch already on)
- [ ] DOI badge added to `README.md`; `doi:` added to `CITATION.cff`
