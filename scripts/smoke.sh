#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
printf '==> Verifying allow and block against the origin counter\n'
sh "$root/scripts/compose.sh" run --rm -T --quiet-pull tester go test -count=1 ./tests/stage02 -run 'TestValidSearchIsForwardedExactlyOnce|TestInvalidPageIsRejectedWithoutReachingOrigin|TestSecurityViolationsAreBlockedWithoutReachingOrigin'
printf '==> Valid search 200 and origin +1, invalid page 400 and +0, security block 403 and +0\n'
