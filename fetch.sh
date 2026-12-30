#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Only this stage uses the network. No project code runs in this container.
set -eu
export GOTOOLCHAIN=local GOWORK=off GOENV=off GOPROXY=https://proxy.golang.org
export GOSUMDB=sum.golang.org GOMODCACHE=/tmp/modules CGO_ENABLED=0 LC_ALL=C
test "$(go env GOVERSION)" = go1.27.4
cd /src
go mod download
go mod verify
go list -mod=readonly -m all > /tmp/graph
cmp /tmp/graph modules.txt
for arch in amd64 arm64; do
    GOARCH=$arch go list -mod=readonly -deps ./... > /dev/null
done
tar -cf /in/modules.tar -C /tmp/modules cache/download
