# HomeNet VPS Caddy

Use this build to run a Naive proxy on a Linux VPS. It includes Caddy with the forward proxy plugin and `naive-check` for troubleshooting. Pick amd64 or arm64 to match the server.

## Download and verify 2.11.9-1

Start in an empty directory with GitHub CLI and GNU coreutils. Stop if any check fails.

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

The archive also contains the build inputs, module lists, licenses and a CycloneDX software inventory.

## Check a local build

Run `python3 -B -m unittest -v test_inventory.py` for the offline packaging tests. The [build workflow](.github/workflows/vps-caddy.yml) downloads dependencies once and compares two offline builds with separate caches. Manual runs on main sign the build records. Version tags on main also publish the files.

[GPL-3.0-or-later](LICENSE). Third-party licenses apply to their respective components.
