# dnsmasq, packaged for Debian with streaming AXFR

This branch, `packaging`, builds Debian packages of
[dnsmasq](https://thekelleys.org.uk/dnsmasq/doc.html) with two changes of
ours: streaming AXFR, so dnsmasq can serve authoritative zones larger than
64 KB to secondary nameservers, and `--dump-config`, which prints the
configuration dnsmasq loaded. They are published as a signed apt
repository at <https://mith.ro/dnsmasq/>.

It follows the "Set A: someone else's code" layout of
[mithro/apt-repo-action's docs/packaging.md](https://github.com/mithro/apt-repo-action/blob/main/docs/packaging.md):
`upstream` is an unmodified mirror of dnsmasq's `master`, and `packaging`
(the default branch) is `upstream` plus our commits, Debian's `debian/`,
this `packaging/` directory and `.github/`.

## What the build follows

| | from | at |
|---|---|---|
| source | `https://thekelleys.org.uk/git/dnsmasq.git`, branch `master`, mirrored as `upstream` | a9880c59 (v2.93-30-ga9880c59, committed 2026-09-04) |
| `debian/` | Debian's packaging, `https://thekelleys.org.uk/git/dnsmasq-debian.git` branch `master` (the `Vcs-Git` Debian's own `debian/control` names), mirrored as `dnsmasq-debian/kelley/master` and merged in with its history | 5b343f90, Debian 2.93-3 (2026-09-16) |

The current commits are the ones `git log --first-parent packaging` shows
as "Merge upstream ..." and "Merge Debian packaging ..."; the table says
where the branch started.

## What we change, and why

1. **Streaming AXFR** (`src/auth.c`, `src/dnsmasq.h`, `src/forward.c`;
   the commit "Implement streaming AXFR for large zone transfers", also on
   branch `mithro/axfr-streaming`). Stock dnsmasq builds an AXFR reply in a
   single 64 KB DNS message, so a zone larger than that can't be
   transferred at all. This sends it as a stream of messages (RFC 5936,
   flushing at 60 KB, bracketed by the SOA). ten64 serves
   `welland.mithis.com` (about 93 KB) to its secondaries this way; on
   2026-06-23 an upgrade to Debian's stock 2.93-1 dropped the patch, the
   secondaries stopped syncing, and DNS-01 certificate renewals failed.
   Not yet sent upstream.
2. **`--dump-config`** (`src/dumpconf.c`, `src/option.c`; the commit "Add
   --dump-config option to dump loaded config and exit", from branch
   `mithro/dump-config`, and two fixes after it). Like `--test`, it reads
   every configuration file and exits, but first prints what it loaded in
   `dnsmasq.conf` syntax, for debugging a configuration split over many
   files (ten64's is in `/etc/dnsmasq.d/`). **The dump is partial: never use
   it as a replacement configuration**; see "What `--dump-config` leaves
   out" below. Not yet sent upstream.
3. **Upstream's `debian` submodule and symlink are removed**, so that
   `debian/` is a plain directory at the root (Debian's, merged with its
   history).
4. **`debian/control`**: `Maintainer` is ours and Debian's moves to
   `XSBC-Original-Maintainer`; `Vcs-Git`/`Vcs-Browser` point here. Package
   names are Debian's, so these packages replace Debian's on upgrade.
5. **debhelper compat 13, not 14**: Debian's 2.93-2 moved to compat 14,
   which needs debhelper 14, and trixie has that only in trixie-backports.
   Our commit reverts that one Debian commit, so all three suites build
   from the same tree. Drop the revert once the oldest suite we build has
   debhelper 14.
6. **`dnsmasq --version` says the package's version** (`debian/rules`).
   Upstream's script asks git, which doesn't answer inside debhelper's
   build, and the binary said `UNKNOWN`.

Debian's own quilt patch (`debian/patches/eliminate-privacy-breaches.patch`)
is still applied by the build, as Debian applies it.

Other branches with changes of ours (`mithro/lease-aware-dns`,
`mithro/pin-wildcard`, `mithro/auth-sec-servers-segfault`) are not in this
build. Two fixes they carry are upstream since 2.93: the mangled NS answers
(or crash) with `--auth-sec-servers`, which ten64's `2.92-1+welland2`
patched, is ca30c826 (the install test's `ns` checks it), and
`OPT_LOG_ONLY_FAILED` is defined since 8fa68a6e.

### What `--dump-config` leaves out

`dnsmasq --test` accepts the dump, but that only says its syntax is right.
A dnsmasq started from it would behave differently, without any warning.

Left out completely, dozens of options, among them:

- DHCP: `dhcp-boot`, `dhcp-match`, `dhcp-ignore`, `dhcp-mac`,
  `dhcp-vendorclass`, `dhcp-userclass`, `tag-if`, `dhcp-relay`,
  `shared-network`, `pxe-service`, `ra-param`;
- DNS: `trust-anchor` (so `dnssec` is printed without its keys),
  `synth-domain`, `filter-A`, `filter-AAAA`, `filter-rr`,
  `cache-rr`, `alias`, `ignore-address`, `ipset`, `nftset`, `add-mac`,
  `add-subnet`, `umbrella`, `local-service`;
- the rest: `enable-dbus`, `enable-ubus`, `log-async`, `tftp-port-range`.

Printed, but changed:

| given | printed | lost |
|---|---|---|
| `dhcp-range=set:lan,...`, `dhcp-host=...,set:known,...` | without `set:` | the tags, and with them every option that depends on one |
| `dhcp-range=::100,::1ff,constructor:eth0,ra-names,64,12h` | `dhcp-range=::,::1ff,12h` | start, interface, mode |
| `dhcp-host=aa:bb:cc:*:*:*,ignore` | `aa:bb:cc:00:00:00` | the wildcard |
| `dhcp-host=id:*,10.0.0.7` | `dhcp-host=10.0.0.7` | the client id |
| `dhcp-hostsdir=/d`, `dhcp-optsdir=/d` | `hostsdir=/d` | read back, the files are hosts files for DNS |
| `dynamic-host=d.example,0.0.0.8,eth0` | `interface-name=d.example,eth0` | the host part of the address |
| `pxe-prompt="F8",5` | `dhcp-option=vendor:10,05:46:38` | the option it becomes is not the same one |
| `domain=lan.example,10.0.0.0/24` | nothing | a domain for one subnet |
| `server=1.1.1.1@192.0.2.9#1234` | `server=1.1.1.1@192.0.2.9` | the source port |
| `server=/a.example/#` | `server=/a.example/` | read back, it means `local=`: never forwarded |
| `auth-soa=2026,hm.example,1200,180,1209600` | `auth-soa=2026,1200,180,1209600` | the hostmaster, and read back, the numbers shift by one |
| `auth-server=ns.example,192.0.2.1` | `auth-server=ns.example` | the address it listens on |
| `interface-name=r.example,eth0/4` | `interface-name=r.example,eth0` | IPv4 only |
| `txt-record=t.example,"v=spf1, ip4:..."` | without the quotes | read back, a comma starts a second string |

## Versions

`2.93+git<N>.g<sha7>-0+welland<M>[~deb<R>][~pr<P>]`, from git, by
apt-repo-action's shared `scripts/deb-version.py` (docs/packaging.md,
"Versions", Set A): `<N>` upstream commits since its release `v2.93`,
`<sha7>` the upstream commit, `<M>` our commits (`git rev-list --count
upstream..HEAD`), `~deb<R>` the suite (13 trixie, 14 forky, none for sid)
and `~pr<P>` a pull request preview. When `upstream` is exactly at a
release and `debian/` is Debian's for it, the base is Debian's version
instead (`2.94-1+welland<M>`).

Between releases this sorts above every Debian revision of the last
release (`2.93-3`, and a later `2.93-4`), so Debian's unpatched package
doesn't replace ours, and below Debian's next release (`2.94-1`), which
does, unless upstream's release has been merged here by then.

**Pin Debian's dnsmasq away on a host that needs our patches.** The version
alone doesn't keep them installed: whenever Debian releases first, its
`2.94-1` is an upgrade from our `2.93+git...`, and silently replaces it.
Nor does merging upstream's 2.94 here before Debian has packaged it: until
`debian/changelog` is Debian's for 2.94, our version is
`2.94-0+welland<M>`, which is below `2.94-1` too. In
`/etc/apt/preferences.d/dnsmasq-welland.pref`:

```
Package: dnsmasq:any dnsmasq-base:any dnsmasq-base-lua:any dnsmasq-utils:any
Pin: release o=Debian
Pin-Priority: -1
```

With the pin, a Debian security update doesn't arrive either: it has to be
merged and published here. If it can wait, merge "Merge upstream v2.94"
together with Debian's packaging of 2.94, so that the version is
`2.94-1+welland<M>`.

## Updating

**New upstream commits.** `.github/workflows/sync-upstream.yml` runs weekly
(and on demand): it fast-forwards `upstream` from dnsmasq's repository
and, if `packaging` doesn't contain it, opens the pull request
"Merge upstream <describe>" from `sync/upstream`. While that is open, later
runs merge newer commits into it and say so in a comment; they keep what
you push to `sync/upstream` and what you write in the description. Its build is a
`workflow_dispatch` run of `deb.yml` on `sync/upstream` (a pull request a
workflow opens starts no checks). Review it, and merge it with a merge
commit. If it conflicts (most likely in the AXFR code, or in
`src/option.c`'s option numbers), the workflow fails and says what to
run:

```sh
git checkout -B sync/upstream origin/packaging
git merge --no-ff origin/upstream -m "Merge upstream $(git describe --tags origin/upstream)"
# resolve, build, test
git push origin sync/upstream
```

Never rebase `packaging`: that rewrites what has been published.

**New Debian packaging.** The same workflow fast-forwards
`dnsmasq-debian/kelley/master` from Debian's packaging repository and
opens "Merge Debian packaging <version>" from `sync/debian`. Merging it
raises the version's base to Debian's new version.

**Mirrors.** `.github/workflows/mirror-upstreams.yml` runs daily (and on
demand) and copies every branch and tag of the repositories we follow into
this one (`packaging/mirror-upstreams.py` has the full mapping):

| source | branches here |
|---|---|
| `https://thekelleys.org.uk/git/dnsmasq.git` | `master`; `aws`, `rfc7440`, ... (its `refs/remotes/origin/*`); `holly/*` (its `refs/remotes/holly/*`) |
| `https://thekelleys.org.uk/git/dnsmasq-debian.git` | `dnsmasq-debian/kelley/*` |
| `https://salsa.debian.org/debian/dnsmasq.git` | `dnsmasq-debian/debian/salsa/*` |
| `https://git.dgit.debian.org/dnsmasq` | `dnsmasq-debian/debian/dgit/*` |

All their tags are copied as they are (`v*`, `debian/*`, `upstream/*`,
`archive/*`). The mirrors follow their sources even when a source rewrites
a branch or moves a tag, and nothing is deleted when a source deletes
something. Three things stop them, and fail the run:

- *The source rewrote `dnsmasq-debian/kelley/master`*, which is what "Merge
  Debian packaging" merges. Neither workflow moves it then, whichever runs
  first. Look at what changed (`git range-diff` or `git diff` between the two
  commits in the message). To accept it, move the branch by hand, and expect
  the next "Merge Debian packaging" to conflict, since `packaging` has the
  old history.
- *Upstream moved a release tag* (`v[0-9]*`). Versions are made from those,
  so ours stays where it was, and "Sync upstream" merges nothing meanwhile,
  whichever runs first. To accept the new one, move the tag here by hand.
  If that puts the release on another commit, check first what
  apt-repo-action's `scripts/deb-version.py` then says: a version must never
  go down.
- *A source has a branch with the name of one that the mirror didn't make*,
  or that somebody has pushed to since. `refs/mirrored/<branch>` records
  what the mirror last pushed, and a branch that isn't at its record is left
  alone. Rename ours; or to give the branch to the mirror,
  `git push origin origin/<branch>:refs/mirrored/<branch>`.

The mirror never writes to `packaging`, `upstream`, `sync/*` or our
`mithro/*` branches at all. `upstream` is sync-upstream.yml's alone and only
fast-forwards, so a rewritten upstream `master` shows up as `master` moving
while `upstream` doesn't, and sync-upstream.yml failing.

**When a sync fails**, its `report` job opens a draft pull request, "Sync
upstream is failing" or "Mirror upstreams is failing", assigned to the
repository's owner, with the failed jobs' messages; each further failure is
a comment on it, and the next success closes it
(`packaging/report-failure.py`; a pull request, because issues are turned
off here). A schedule that GitHub has stopped running isn't reported.

To test the sync without touching `packaging`, run it by hand with another
`base`: `gh workflow run sync-upstream.yml -R mithro/dnsmasq -f base=<branch>`.

**A new patch of ours** is an ordinary commit on a branch, in a pull
request against `packaging`, with an `Upstream:` trailer saying where it
stands upstream.

## Building locally

```sh
git fetch origin upstream          # the version counts commits since it
sudo apt-get build-dep ./
python3 <apt-repo-action>/scripts/deb-version.py --suite sid --owner-tag welland \
    --upstream-branch upstream --upstream-tag-match 'v[0-9]*' --write-changelog
dpkg-buildpackage -us -uc -b
git checkout debian/changelog
```

`packaging/install-test.sh` is the install test CI runs, as root in a clean
`debian:<suite>` container with the `.deb`s in `/debs`. With `DEBS=apt` it
installs from the container's apt sources instead, so it shows that the
patches' tests do fail without them: on Debian's own package,
`TESTS=axfr` and `TESTS=dump-config` must each fail.

```sh
docker run --rm -v "$PWD/packaging:/packaging:ro" -e DEBS=apt -e TESTS=axfr \
    debian:sid sh /packaging/install-test.sh
```

## Install

The packages are built for trixie, forky and sid, on amd64, i386, arm64,
armhf and riscv64. Signing key fingerprint
`52BB 8AD2 DE80 FF4C 0E80  ADA2 C587 9658 95C3 858B`.

Debian 13 (trixie):

```sh
sudo install -d -m0755 /etc/apt/keyrings
curl -fsSL https://mith.ro/dnsmasq/dnsmasq.gpg | sudo tee /etc/apt/keyrings/dnsmasq.gpg > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/dnsmasq.gpg] https://mith.ro/dnsmasq/trixie/ ./" \
  | sudo tee /etc/apt/sources.list.d/dnsmasq.list
sudo apt update
```

Debian 14 (forky):

```sh
sudo install -d -m0755 /etc/apt/keyrings
curl -fsSL https://mith.ro/dnsmasq/dnsmasq.gpg | sudo tee /etc/apt/keyrings/dnsmasq.gpg > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/dnsmasq.gpg] https://mith.ro/dnsmasq/forky/ ./" \
  | sudo tee /etc/apt/sources.list.d/dnsmasq.list
sudo apt update
```

Debian unstable (sid):

```sh
sudo install -d -m0755 /etc/apt/keyrings
curl -fsSL https://mith.ro/dnsmasq/dnsmasq.gpg | sudo tee /etc/apt/keyrings/dnsmasq.gpg > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/dnsmasq.gpg] https://mith.ro/dnsmasq/sid/ ./" \
  | sudo tee /etc/apt/sources.list.d/dnsmasq.list
sudo apt update
```

Then `sudo apt install dnsmasq` (or `dnsmasq-base` alone, or
`dnsmasq-base-lua` for the Lua-scripting build). These versions sort above
Debian's own for the same Debian release, so `apt upgrade` keeps them
installed until Debian's version moves past ours. On a host that needs the
patches, pin Debian's away: see "Versions".
