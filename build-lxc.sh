#!/bin/bash
#
# build-lxc.sh — build a static go-reverse-proxy and emit an LXC-ready tarball.
export PATH=/opt/go/bin:$PATH

#   ./build-lxc.sh [output-dir]        (default: ./dist)
#
# Produces:  <out>/go-reverse-proxy-lxc.tgz
#
# Extract on the LXC host as root:
#
#   cd /var/lib/lxc && sudo tar xzf /path/to/go-reverse-proxy-lxc.tgz
#   sudo lxc-start -n go-reverse-proxy
#
# The tarball's single top-level entry is "go-reverse-proxy/", so extracting in
# /var/lib/lxc yields exactly:
#
#   /var/lib/lxc/go-reverse-proxy/config                          (LXC config)
#   /var/lib/lxc/go-reverse-proxy/rootfs/go-reverse-proxy         (static binary)
#   /var/lib/lxc/go-reverse-proxy/rootfs/config.yaml              (proxy config)
#   /var/lib/lxc/go-reverse-proxy/rootfs/etc/ssl/certs/ca-certificates.crt
#   /var/lib/lxc/go-reverse-proxy/rootfs/etc/nginx/ssl/*          (TLS, if readable)
#
# Everything in the rootfs is self-contained: the binary is built with
# CGO_ENABLED=0 so there is no glibc to carry, and no base image is needed.
set -euo pipefail

CONTAINER=go-reverse-proxy
OUT=${1:-./dist}

# Network knobs for the generated LXC config. Override on the command line:
#   LXC_IPV4=10.0.3.240/24 LXC_MAC=00:16:3e:9a:1c:77 ./build-lxc.sh
LXC_BRIDGE=${LXC_BRIDGE:-lxcbr0}
LXC_IPV4=${LXC_IPV4:-10.0.3.2/24}
LXC_GATEWAY=${LXC_GATEWAY:-10.0.3.1}
# MAC must be unique per container on the bridge; randomised from the
# 00:16:3e OUI that LXC reserves, so clones do not collide.
LXC_MAC=${LXC_MAC:-$(printf '00:16:3e:%02x:%02x:%02x' \
  $((RANDOM & 0xff)) $((RANDOM & 0xff)) $((RANDOM & 0xff)))}

# The proxy parses YAML and JSON identically (YAML is a superset), so the
# extension is cosmetic. One variable names the file inside the rootfs.
SRC_CONFIG=${SRC_CONFIG:-config.prod.yaml}
DEST_CONFIG=${DEST_CONFIG:-config.yaml}
CA_BUNDLE=${CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}
TLS_DIR=${TLS_DIR:-/etc/nginx/ssl}

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ROOT="$STAGE/$CONTAINER"
FS="$ROOT/rootfs"
mkdir -p "$FS/etc/ssl/certs" "$FS/etc/nginx/ssl"

log() { printf '%s\n' "$*"; }

# 1. Static binary. -extldflags -static plus CGO_ENABLED=0 gives a pure Go
#    static link; without CGO there is no libc dependency at all.
log "==> building static binary"
CGO_ENABLED=0 GOOS=linux GOARCH=${GOARCH:-amd64} \
  go build -trimpath -a -ldflags "-s -w -extldflags \"-static\"" \
  -o "$FS/$CONTAINER" .

# Capture before grepping: `grep -q` exits at the first match and SIGPIPEs ldd,
# which pipefail reports as a failed pipeline.
ldd_out=$(ldd "$FS/$CONTAINER" 2>&1 || true)
case "$ldd_out" in
  *"not a dynamic executable"*) log "    static: verified (no dynamic dependencies)" ;;
  *) log "    WARNING: not a static build:"; log "    $ldd_out" ;;
esac
file "$FS/$CONTAINER" | sed 's/^/    /'
chmod 0755 "$FS/$CONTAINER"

# 2. Proxy config. lxc.init.cwd is "/", so init.cmd "-config $DEST_CONFIG"
#    resolves to /$DEST_CONFIG inside the container.
if [ -f "$SRC_CONFIG" ]; then
  cp "$SRC_CONFIG" "$FS/$DEST_CONFIG"
  log "==> proxy config: $SRC_CONFIG -> /$DEST_CONFIG"
else
  log "!! no $SRC_CONFIG; writing a minimal one you must edit"
  cat > "$FS/$DEST_CONFIG" <<'YAML'
port: 443
default_ssl: true
default_crt: /etc/nginx/ssl/server-prod.crt
default_key: /etc/nginx/ssl/server-prod.key
# No vhosts: the proxy starts and logs, and every request 404s until you add
# at least one. Starting with an empty list is deliberate — a half-copied config
# would otherwise serve the wrong host on port 443.
vhosts: []
YAML
fi

# 3. CA bundle. Without it, every TLS vhost with allow_insecure=false fails
#    verification, and this rootfs has no distro package to provide it.
if [ -r "$CA_BUNDLE" ]; then
  cp "$CA_BUNDLE" "$FS/etc/ssl/certs/ca-certificates.crt"
  log "==> CA bundle: $(grep -c 'BEGIN CERTIFICATE' "$CA_BUNDLE") certificates"
else
  log "!! CA bundle $CA_BUNDLE unreadable — TLS verification will fail"
fi

# 4. TLS material. The config points at /etc/nginx/ssl/*.key, which does not
#    exist inside the container; copy it in when we can read it. The key is
#    normally 0600 root, so run this script with sudo to include it.
copied=0
if [ -d "$TLS_DIR" ]; then
  for f in server-prod.crt server-prod.key; do
    if [ -r "$TLS_DIR/$f" ]; then
      # Resolve symlinks (server-prod.crt -> fullchain-star.kaykraft.org.crt)
      cp -L "$TLS_DIR/$f" "$FS/etc/nginx/ssl/$f"
      copied=$((copied + 1))
      log "==> TLS: $f"
    fi
  done
fi
chmod 0700 "$FS/etc/nginx/ssl"
chmod 0600 "$FS/etc/nginx/ssl/"* 2>/dev/null || true
if [ "$copied" -lt 2 ]; then
  log "!! TLS key/cert not copied (need root). Bind will fail with 'no such file'."
  log "   Fix on the host:  sudo cp -L $TLS_DIR/server-prod.{crt,key} \\"
  log "                     /var/lib/lxc/$CONTAINER/rootfs/etc/nginx/ssl/"
fi

# 5. /etc/hosts + /etc/resolv.conf. This rootfs has no distro, so there is no
#    nsswitch/hosts at all; Go's resolver needs resolv.conf for every upstream
#    hostname, and "no DNS at all" is otherwise the first surprise on boot.
printf '127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n' > "$FS/etc/hosts"
if [ -r /etc/resolv.conf ]; then
  cp /etc/resolv.conf "$FS/etc/resolv.conf"
  log "==> resolv.conf: $(grep -c '^nameserver' "$FS/etc/resolv.conf" 2>/dev/null || echo 0) nameserver(s)"
else
  printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$FS/etc/resolv.conf"
  log "==> resolv.conf: using 1.1.1.1/8.8.8.8"
fi

# 6. LXC config, from your origin. Changed: the MAC (randomised, unique per
#    build) and rootfs path. lxc.autodev gives /dev/null+/dev/urandom, which
#    LXC's own common.conf expects for its tty/console devices.
cat > "$ROOT/config" <<LXC
lxc.net.0.type = veth
lxc.net.0.link = $LXC_BRIDGE
lxc.net.0.flags = up
lxc.net.0.hwaddr = $LXC_MAC
lxc.net.0.ipv4.address = $LXC_IPV4
lxc.net.0.ipv4.gateway = $LXC_GATEWAY

lxc.rootfs.path = dir:/var/lib/lxc/$CONTAINER/rootfs
lxc.execute.cmd = '/$CONTAINER' '-config' '$DEST_CONFIG'
lxc.console.logfile = /var/log/$CONTAINER.log
#lxc.console.logfile = /dev/null
lxc.init.cmd = '/$CONTAINER -config $DEST_CONFIG'
lxc.mount.auto = proc:mixed sys:mixed cgroup:mixed
lxc.environment = PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
lxc.environment = TZ=Australia/Brisbane
lxc.include = /usr/share/lxc/config/common.conf
lxc.include = /usr/share/lxc/config/oci.common.conf
lxc.uts.name = $CONTAINER
lxc.init.uid = 0
lxc.init.gid = 0
lxc.init.cwd = /
lxc.start.auto = 1
lxc.autodev = 1
LXC
log "==> LXC config: mac=$LXC_MAC ipv4=$LXC_IPV4 gw=$LXC_GATEWAY bridge=$LXC_BRIDGE"

# 7. Tarball. Only the container dir goes in: extracting into /var/lib/lxc must
#    not also sprinkle files into /var/lib/lxc/var/log. LXC creates the
#    lxc.console.logfile itself under /var/log on start.
#    --owner/--group 0 keeps the tree root-owned whoever runs this script.
mkdir -p "$OUT"
TARBALL="$(cd "$OUT" && pwd)/$CONTAINER-lxc.tgz"
tar --owner=0 --group=0 --numeric-owner -czf "$TARBALL" -C "$STAGE" "$CONTAINER"

log "==> wrote $TARBALL"
tar tzf "$TARBALL" | sed 's/^/    /'
ls -l "$TARBALL" | sed 's/^/    /'
log "deploy:  cd /var/lib/lxc && sudo tar xzf $(basename "$TARBALL")"
