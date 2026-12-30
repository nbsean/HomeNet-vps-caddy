#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Mount the checked module download cache read-only at /in/modules.tar.
set -eu
export GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off GOSUMDB=off GOWORK=off GOENV=off
export GOOS=linux LC_ALL=C
test "$(go env GOVERSION)" = go1.27.4
for round in a b; do
    root="/tmp/rebuild-$round"
    mkdir -p "$root/src" "$root/modules"
    export GOMODCACHE="$root/modules" GOCACHE="$root/build"
    tar -xf /in/modules.tar -C "$GOMODCACHE"
    cd "$root/src"
    cp /src/main.go /src/go.mod /src/go.sum .
    cp -r /src/check .
    go mod verify
    go list -mod=readonly -m all > modules.txt
    cmp modules.txt /src/modules.txt
    for arch in amd64 arm64; do
        name=caddy-linux-$arch
        GOARCH=$arch go build -buildvcs=false -mod=readonly -trimpath -ldflags="-s -w -buildid=" -o "$name" .
        go version -m "$name" > "$name.modules"
        grep -Fq 'github.com/caddyserver/caddy/v2	v2.11.9	h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=' "$name.modules"
        grep -Fq 'github.com/klzgrad/forwardproxy	v0.0.0-20261022172731-e747854e7874	h1:mPxEAShMwwnq1AC2kVYxzYlcPkchA7qLGK7mLgx8XtY=' "$name.modules"
        if [ "$round" = a ]; then
            cp "$name" "$name.modules" /out/
        else
            cmp "$name" "/out/$name"
            cmp "$name.modules" "/out/$name.modules"
        fi
        sha256sum "$name"
        name=naive-check-linux-$arch
        GOARCH=$arch go build -buildvcs=false -mod=readonly -trimpath -ldflags="-s -w -buildid=" -o "$name" ./check
        go version -m "$name" > "$name.modules"
        if [ "$round" = a ]; then
            cp "$name" "$name.modules" /out/
        else
            cmp "$name" "/out/$name"
            cmp "$name.modules" "/out/$name.modules"
        fi
        sha256sum "$name"
    done
    cmp go.mod /src/go.mod
    cmp go.sum /src/go.sum
done
cd /out
cp "$(go env GOROOT)/LICENSE" Go-LICENSE
./caddy-linux-amd64 list-modules | grep -Fx http.handlers.forward_proxy
sha256sum caddy-linux-amd64 caddy-linux-arm64 naive-check-linux-amd64 naive-check-linux-arm64 > SHA256SUMS
