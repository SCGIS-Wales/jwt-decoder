### Install

The commands below install jwtscope into an environment of its own, so they never change the packages other tools use.

From PyPI:

```bash
uv tool install "jwtscope[all]==$version"
jwtd --version
```

Or download this release with wget, check it and install it:

```bash
mkdir jwtscope-$version && cd jwtscope-$version
wget https://github.com/$repository/releases/download/$tag/jwtscope-$version-py3-none-any.whl
wget https://github.com/$repository/releases/download/$tag/SHA256SUMS
# On macOS, use shasum -a 256 in place of sha256sum
sha256sum --check --ignore-missing SHA256SUMS &&
  uv tool install "./jwtscope-$version-py3-none-any.whl[all]"
jwtd --version
```

Optionally, check the wheel's build provenance with the GitHub CLI:

```bash
gh attestation verify jwtscope-$version-py3-none-any.whl --repo $repository
```

Both installs pin this version, so upgrade with `uv tool install "jwtscope[all]@latest"`; after that, `uv tool upgrade jwtscope` keeps it current.

Behind a private package index, uv reads its URL from `UV_DEFAULT_INDEX`.
