# HomeNet VPS Caddy

Reproducible Linux builds of Caddy with the Naive forward proxy plugin and
the `naive-check` diagnostic tool for amd64 and arm64. The Go module path
is retained for binary compatibility. The build needs only this repository,
the pinned Go image and public Go dependencies.

## Verify version 2.11.9-1

Run in an empty directory with GitHub CLI and GNU coreutils.

```sh
set -eu
repo=nbsean/HomeNet-vps-caddy
tag=v2.11.9-1
archive=vps-caddy-2.11.9-1.tar
gh release download "$tag" -R "$repo" -p SHA256SUMS -p "$archive"
for file in SHA256SUMS "$archive"; do
  gh attestation verify "$file" -R "$repo" --source-ref "refs/tags/$tag" \
    --signer-workflow "$repo/.github/workflows/vps-caddy.yml" --deny-self-hosted-runners
done
mkdir unpacked
tar -xf "$archive" -C unpacked
cmp SHA256SUMS unpacked/SHA256SUMS
(cd unpacked && sha256sum --check ../SHA256SUMS)
```

The tar includes the binaries, linked module reports, licenses, CycloneDX
SBOM and build inputs. Run `python3 -B -m unittest -v test_inventory.py`
for offline packaging tests. The [build workflow](.github/workflows/vps-caddy.yml)
fetches modules once and compares two offline builds with independent caches.
A manual run on main attests the outputs. Version tags on main also publish
the verified files as release assets.

Licensed under [GPL-3.0-or-later](LICENSE). Third-party components retain their
respective licenses.
