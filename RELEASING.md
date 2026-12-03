# Releasing

Releases are automated with [release-please](https://github.com/googleapis/release-please).
Nobody edits version numbers, tags or release notes by hand.

## How a release happens

1. Every pull request is squash merged, so its title becomes the commit message on `main`.
   Titles follow [Conventional Commits](https://www.conventionalcommits.org/), and the
   `Pull request title` check enforces it.
2. On every push to `main`, the `Release` workflow keeps one release pull request up to
   date. It sets the next version in `pyproject.toml`, `uv.lock` and
   `.release-please-manifest.json` and adds the changes to `CHANGELOG.md`.

   | Title | Release |
   |---|---|
   | `fix: ...` | patch |
   | `feat: ...` | minor |
   | `feat!: ...`, `fix!: ...` or a `BREAKING CHANGE:` footer | major |
   | `build:`, `ci:`, `docs:`, `test:`, `chore:`, `refactor:`, `style:` | none on its own |

3. Merge the release pull request when you want to ship. The workflow then:
   * tags the merge commit `vX.Y.Z` and creates the GitHub release;
   * runs the full CI on that commit, including the build and the smoke tests of the
     installed wheel on Linux, macOS and Windows;
   * publishes exactly the wheel and sdist that CI built to PyPI through trusted
     publishing, with attestations;
   * attaches the wheel, the sdist, `SHA256SUMS`, a CycloneDX SBOM and the build
     provenance bundle to the GitHub release. This does not wait for PyPI, so the
     release is complete even when the upload has to be rerun;
   * adds an Install section with the uv and wget commands for that version to the notes.

## One time setup

These steps need the repository owner.

1. **PyPI.** Add a pending trusted publisher: project `jwtscope`, owner `SCGIS-Wales`,
   repository `jwt-decoder`, workflow `release.yml`, environment `pypi`.
2. **GitHub environment.** Create the environment `pypi` and restrict its deployments to
   the `main` branch. Add yourself as a required reviewer if you want to approve each
   upload.
3. **Release token.** Without one, release-please uses the workflow's `GITHUB_TOKEN`.
   That needs **Settings, Actions, General, Allow GitHub Actions to create and approve
   pull requests** (an organisation owner may have to allow it first). Pull requests
   opened with `GITHUB_TOKEN` do not start CI, so the release pull request shows no
   checks; the workflow still runs the full CI on the release commit before it publishes
   anything. Once `main` requires checks, give release-please its own token instead,
   so CI runs on its pull request. Use either:
   * a GitHub App installed on this repository with read and write access to contents,
     pull requests and issues (release-please labels its pull requests). Store its client
     ID as the Actions variable `RELEASE_APP_CLIENT_ID` and its private key as the secret
     `RELEASE_APP_PRIVATE_KEY`; or
   * a fine grained personal access token with the same access to this repository only,
     stored as the secret `RELEASE_TOKEN`.
4. **Repository settings.** Allow auto merge and squash merging with the pull request
   title as the commit title. Protect `main`: require pull requests and the CI, security
   and title checks, and block force pushes. Keep immutable releases turned off, because
   the assets are attached after release-please publishes the release.

## Dependency updates

Dependabot opens weekly grouped updates for Python packages (`build:`) and GitHub Actions
(`ci:`) once a release is seven days old. Patch and minor updates merge themselves once
every required check passes; major updates wait for a review. Lock file updates do not
change what users install, so they never create a release on their own.

Auto merge runs with `GITHUB_TOKEN`, and pushes made with that token do not start
workflows. The release pull request therefore catches up with those merges on the next
push to `main`, or when you run the `Release` workflow manually.

## When something fails

Every job can be rerun safely: PyPI skips files it already has and the asset upload
replaces existing files. Open the failed run in the Actions tab and choose
**Re-run failed jobs**. If the PyPI upload failed because the trusted publisher was not
set up yet, set it up first; the rerun publishes the files the run already built. Never move or recreate a release tag; fix forward with a new
release instead.
