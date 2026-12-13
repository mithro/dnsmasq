#!/bin/sh
# Install test (apt-repo-action's docs/packaging.md, "Builds"): run as root in
# a clean debian:<suite> container, with the built .debs in /debs.
#
# 1. The packages install from the Debian archive's dependencies, both
#    flavours (dnsmasq-base, then dnsmasq-base-lua, which replaces it).
# 2. `dnsmasq --version` runs.
# 3. Our patch works: a zone far larger than one 64 KB DNS message transfers
#    completely over AXFR. Stock dnsmasq fails this; see packaging/README.md.
# 4. --dump-config (ours) prints a configuration that dnsmasq reads back.
# 5. NS queries are answered with --auth-sec-servers and no interface in
#    --auth-server. We patched that until upstream's ca30c826 (2.93) fixed it.
#
# From the environment:
#   DEBS   the directory of .debs to install (/debs), or "apt": whatever the
#          container's own apt sources offer. That tests a published
#          repository, or Debian's unpatched package, which must fail 3 and 4.
#   TESTS  which tests to run: "axfr dump-config ns", all of them, by default.
set -eu

DEBS=${DEBS:-/debs}
TESTS=${TESTS:-axfr dump-config ns}
RECORDS=5000
PORT=5353
ZONE=axfr.test

export DEBIAN_FRONTEND=noninteractive
# No service starts in a container: without this dnsmasq's postinst would try
# to start the daemon.
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod +x /usr/sbin/policy-rc.d

if [ -e /apt-sources/install.sh ]; then sh /apt-sources/install.sh; fi
apt-get update
apt-get install -y --no-install-recommends bind9-dnsutils

install() {
    if [ "$DEBS" = apt ]; then
        apt-get install -y --no-install-recommends "$@"
        return
    fi
    for pkg in "$@"; do
        shift
        set -- "$@" "$DEBS/${pkg}"_*.deb
    done
    apt-get install -y --no-install-recommends "$@"
}

echo "== dnsmasq, dnsmasq-base, dnsmasq-utils"
install dnsmasq dnsmasq-base dnsmasq-utils
dpkg-query -W 'dnsmasq*'
dnsmasq --version
if dnsmasq --version | grep -q UNKNOWN; then
    echo "dnsmasq doesn't know its own version" >&2
    exit 1
fi

axfr_test() {
    dir=$(mktemp -d)
    i=0
    while [ "$i" -lt "$RECORDS" ]; do
        echo "10.$((i / 65536)).$((i / 256 % 256)).$((i % 256)) host-with-a-longish-name-$i.$ZONE"
        i=$((i + 1))
    done > "$dir/hosts"
    dnsmasq --keep-in-foreground --user=root --pid-file= \
        --port="$PORT" --listen-address=127.0.0.1 --bind-interfaces \
        --no-hosts --no-resolv --addn-hosts="$dir/hosts" \
        --auth-server="ns.$ZONE,127.0.0.1" --auth-zone="$ZONE" --auth-peer=127.0.0.1 \
        --log-facility="$dir/log" &
    pid=$!
    n=0
    until dig +short +time=1 +tries=1 -p "$PORT" @127.0.0.1 SOA "$ZONE" | grep -q .; do
        n=$((n + 1))
        if [ "$n" -ge 30 ]; then
            echo "dnsmasq didn't answer on port $PORT" >&2
            cat "$dir/log" >&2
            kill "$pid"
            exit 1
        fi
        sleep 1
    done
    dig +time=10 +tries=1 -p "$PORT" @127.0.0.1 AXFR "$ZONE" > "$dir/axfr"
    kill "$pid"
    wait "$pid" || true
    tail -n 4 "$dir/axfr"
    got=$(grep -c "[[:space:]]IN[[:space:]]A[[:space:]]" "$dir/axfr" || true)
    soa=$(grep -c "[[:space:]]IN[[:space:]]SOA[[:space:]]" "$dir/axfr" || true)
    bytes=$(sed -n 's/^;; XFR size:.* bytes \([0-9]*\)).*/\1/p' "$dir/axfr")
    echo "AXFR of $ZONE: $got A records (want $RECORDS), $soa SOA (want 2), ${bytes:-?} bytes"
    if [ "$got" -ne "$RECORDS" ] || [ "$soa" -ne 2 ]; then
        echo "AXFR incomplete: streaming AXFR is broken" >&2
        cat "$dir/log" >&2
        exit 1
    fi
    if [ -z "$bytes" ] || [ "$bytes" -le 65535 ]; then
        echo "the zone fitted in one message, so this tested nothing: raise RECORDS" >&2
        exit 1
    fi
    rm -rf "$dir"
}

dump_config_test() {
    dir=$(mktemp -d)
    cat > "$dir/in.conf" <<'CONF'
no-resolv
server=/example.org/10.0.0.1
auth-server=ns.example.com
auth-zone=example.com,10.1.0.0/24
host-record=foo.example.com,10.1.0.5,2001:db8::5
mx-host=example.com,mail.example.com,10
dhcp-range=10.1.0.100,10.1.0.200,12h
dhcp-host=aa:bb:cc:dd:ee:ff,box,10.1.0.50
CONF
    dnsmasq --conf-file="$dir/in.conf" --dump-config > "$dir/out.conf"
    cat "$dir/out.conf"
    for want in 'no-resolv' 'server=/example.org/10.0.0.1' \
            'auth-zone=example.com,10.1.0.0/24' \
            'host-record=foo.example.com,10.1.0.5,2001:db8::5' \
            'mx-host=example.com,mail.example.com,10' \
            'dhcp-range=10.1.0.100,10.1.0.200,12h' \
            'dhcp-host=aa:bb:cc:dd:ee:ff,box,10.1.0.50'; do
        if ! grep -qxF "$want" "$dir/out.conf"; then
            echo "--dump-config didn't print: $want" >&2
            exit 1
        fi
    done
    if grep -q '^mx-target=' "$dir/out.conf"; then
        echo "--dump-config printed the defaulted mx-target" >&2
        exit 1
    fi
    if ! grep -q '^# PARTIAL' "$dir/out.conf"; then
        echo "--dump-config didn't say that the dump is partial" >&2
        exit 1
    fi
    dnsmasq --conf-file="$dir/out.conf" --test
    rm -rf "$dir"
}

ns_test() {
    dir=$(mktemp -d)
    dnsmasq --keep-in-foreground --user=root --pid-file= --conf-file=/dev/null \
        --port="$PORT" --listen-address=127.0.0.1 --bind-interfaces \
        --no-hosts --no-resolv --host-record="www.$ZONE,10.0.0.1" \
        --auth-server="ns1.$ZONE" --auth-sec-servers="ns2.$ZONE" --auth-zone="$ZONE" \
        --log-facility="$dir/log" &
    pid=$!
    n=0
    until dig +short +time=1 +tries=1 -p "$PORT" @127.0.0.1 A "www.$ZONE" | grep -qx 10.0.0.1; do
        n=$((n + 1))
        if [ "$n" -ge 30 ]; then
            echo "dnsmasq didn't answer on port $PORT" >&2
            cat "$dir/log" >&2
            exit 1
        fi
        sleep 1
    done
    dig +time=5 +tries=1 -p "$PORT" @127.0.0.1 NS "$ZONE" > "$dir/ns" || true
    cat "$dir/ns"
    if ! grep -qE "^$ZONE\.[[:space:]].*[[:space:]]NS[[:space:]]+ns2\.$ZONE\.\$" "$dir/ns"; then
        echo "the NS answer lacks ns2.$ZONE" >&2
        exit 1
    fi
    if ! kill "$pid"; then
        echo "dnsmasq died answering an NS query" >&2
        exit 1
    fi
    wait "$pid" || true
    rm -rf "$dir"
}

run_tests() {
    for t in $TESTS; do
        echo "== test: $t"
        case "$t" in
            axfr) axfr_test ;;
            dump-config) dump_config_test ;;
            ns) ns_test ;;
            *) echo "unknown test: $t" >&2; exit 1 ;;
        esac
    done
}

run_tests

echo "== dnsmasq-base-lua (replaces dnsmasq-base)"
install dnsmasq-base-lua
dpkg-query -W 'dnsmasq*'
dnsmasq --version | grep -i 'lua'
run_tests

echo "install test passed"
