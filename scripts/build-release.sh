#!/bin/sh
# Builds the release binaries of cryptr into dist/: static, without cgo,
# for Linux and Windows on amd64 and arm64, plus SHA256SUMS.
# Usage: scripts/build-release.sh VERSION   (for example 1.0.0)
set -eu
version=${1:?usage: scripts/build-release.sh VERSION}
cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
	os=${target%/*}
	arch=${target#*/}
	out=dist/cryptr-$version-$os-$arch
	[ "$os" = windows ] && out=$out.exe
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X github.com/UserXXone/cryptr/internal/cli.Version=$version" \
		-o "$out" ./cmd/cryptr
	echo "built $out"
done
cp LICENSE THIRD_PARTY_NOTICES.md dist/
(cd dist && sha256sum cryptr-* > SHA256SUMS)
echo "checksums in dist/SHA256SUMS"
