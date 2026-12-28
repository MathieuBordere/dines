# The container

An image with only the resolver and its configuration, for one Proxmox host and an OpenWrt router. The [environment](../docs/ENVIRONMENT.md) says why it is built like this.

| File | What it is |
|---|---|
| `build.sh` | Proves and builds the resolver, and makes the image and its configuration |
| `Dockerfile` | The image |
| `test.sh` | Checks the image in Docker |
| `dines-watch@.service`, `dines-watch@.timer` | Start the container again if it stopped |
| `dines.logrotate` | Limits the log on the host |

## What to know first

- **The internet provider can read the lookups.** The resolver asks name servers without encryption, as nearly all resolvers do. With a DNS-over-HTTPS proxy alone, the provider doesn't see them.
- **The fallback servers must check DNSSEC too.** dnsmasq asks them whatever the resolver refuses.
- **A name that all servers refuse gets no answer from dnsmasq,** so devices wait until they give up. This is how `--strict-order` works in dnsmasq 2.91 and 2.93: after the last server fails, it stays silent. Without strict order it picks a server by itself, and the resolver would only get some of the questions.
- **While the resolver is down, each new lookup waits** until the device asks again, often some seconds.
- **The timer only sees whether the program runs,** not whether it answers.
- **The log has no times.** `/var/log/dines.log` only says what happened, and in which order.

## Steps

Run them in this order. Each has a check and an undo; stop if a check fails. They were written for Proxmox VE 9.3 and OpenWrt 25.12.

### 1. Build

On the computer with this repository:

```sh
IP=192.0.2.227 ROUTER=192.0.2.1
container/test.sh
container/build.sh $IP $ROUTER dines.tar
```

- **Check:** `test.sh` ends with `PASS`, and `build.sh` prints the checksum of `dines.tar`.
- **Undo:** `rm dines.tar; docker rmi dines`

### 2. Settings and files on the Proxmox host

Every shell on the host needs these settings, as root:

```sh
CT=201 IP=192.0.2.227 ROUTER=192.0.2.1 BITS=24
STORAGE=local-zfs BRIDGE=vmbr0 DIR=/root/dines
```

Copy `dines.tar`, both `dines-watch@` files and `dines.logrotate` to `$DIR`. If they are in a container of the same host, `pct pull NUMBER /path/to/file $DIR/file` does it. Then:

```sh
install -m 644 $DIR/dines.tar /var/lib/vz/template/cache/dines.tar
sha256sum /var/lib/vz/template/cache/dines.tar; ls -l /var/lib/vz/template/cache/dines.tar
pveam list local | grep dines
pct status $CT; qm status $CT
ping -c 2 -W 1 $IP; ip neigh show $IP
```

- **Check:** the checksum is that of `build.sh`, everyone may read the file (`-rw-r--r--`), because Proxmox unpacks it as a user without rights, `pveam` lists the image, both `status` commands say that the configuration doesn't exist, and nobody answers at the address (`FAILED` or `INCOMPLETE`).
- **Undo:** `rm -r $DIR /var/lib/vz/template/cache/dines.tar`

### 3. Firewall rules, before anything uses them

The rules of a container only work if the firewall is on for the whole datacenter. `enable: 0` keeps the host itself unfiltered. The traffic of the other containers then passes through the kernel's connection tracking, and the second line keeps the firewall from dropping what that finds odd.

```sh
[ ! -e /etc/pve/firewall/cluster.fw ] && [ ! -e /etc/pve/local/host.fw ] && [ ! -e /etc/pve/firewall/$CT.fw ] && echo free
mkdir -p /etc/pve/firewall
cat >/etc/pve/local/host.fw <<EOF
[OPTIONS]
enable: 0
nf_conntrack_allow_invalid: 1
EOF
cat >/etc/pve/firewall/$CT.fw <<EOF
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP
dhcp: 0
ndp: 0
ipfilter: 1

[RULES]
IN ACCEPT -source $ROUTER -p udp -dport 5300
IN ACCEPT -source $ROUTER -p tcp -dport 5300
OUT DROP -dest 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/3
OUT ACCEPT -dest 0.0.0.0/0 -p udp -dport 53
OUT ACCEPT -dest 0.0.0.0/0 -p tcp -dport 53
EOF
cat /etc/pve/local/host.fw /etc/pve/firewall/$CT.fw; pve-firewall status
```

- **Check:** the first line prints `free`; if not, stop, because the files would be overwritten. The files hold the right addresses, and the firewall is still `disabled`.
- **Undo:** `rm -f /etc/pve/firewall/$CT.fw /etc/pve/local/host.fw`, but only after the undo of step 5.

The rules drop all IPv6, because the last two only allow IPv4.

### 4. Create the container, without starting it

```sh
pct create $CT local:vztmpl/dines.tar --hostname dines --ostype unmanaged --arch amd64 --unprivileged 1 \
  --rootfs $STORAGE:1,ro=1 --cores 1 --memory 128 --swap 0 --onboot 1 \
  --net0 name=eth0,bridge=$BRIDGE,firewall=1,host-managed=1,ip=$IP/$BITS,gw=$ROUTER
cat >>/etc/pve/lxc/$CT.conf <<EOF
lxc.prlimit.nofile: 4096
lxc.cgroup2.pids.max: 16
lxc.console.logfile: /var/log/dines.log
EOF
cat /etc/pve/lxc/$CT.conf; pct status $CT
```

- **Check:** creating says `Detected OCI archive`. The configuration has `entrypoint: /resolver /dines.conf`, `unprivileged: 1`, `ro=1`, `firewall=1`, `lxc.init.uid: 1000`, `lxc.init.gid: 1000`, `lxc.signal.halt: SIGTERM` and the three new lines. The container is `stopped`.
- **Undo:** `pct destroy $CT`. This also removes `/etc/pve/firewall/$CT.fw`.

### 5. Turn the firewall on

The first command turns it off again after 5 minutes, in case it locks you out.

```sh
systemd-run --unit=dines-firewall-undo --on-active=5min /bin/sh -c 'rm -f /etc/pve/firewall/cluster.fw; pve-firewall restart'
cat >/etc/pve/firewall/cluster.fw <<EOF
[OPTIONS]
enable: 1
EOF
sleep 15; pve-firewall status
iptables -S PVEFW-INPUT; iptables -S PVEFW-OUTPUT; iptables -S | grep "veth${CT}i0"
```

- **Check:** the status is `enabled/running`. `PVEFW-INPUT` and `PVEFW-OUTPUT` have no `-A` lines that drop or jump, so the host is unfiltered. The rules of step 3 are there for `veth201i0`. A **new** SSH connection to the host, its web interface, and the other containers still work.
- **Then keep it:** `systemctl stop dines-firewall-undo.timer; ls /etc/pve/firewall/cluster.fw`. If the file is gone, the 5 minutes were over: start this step again.
- **Undo:** `rm /etc/pve/firewall/cluster.fw; pve-firewall restart; sleep 15; pve-firewall status`

### 6. Start it

```sh
pct start $CT; sleep 2; pct status $CT; cat /var/log/dines.log
PID=$(lxc-info -n $CT -pH)
grep -E '^(Uid|Gid|CapEff|CapPrm):' /proc/$PID/status
grep 'open files' /proc/$PID/limits; grep ' / ' /proc/$PID/mounts
(cd /sys/fs/cgroup/lxc/$CT && grep . memory.max memory.swap.max pids.max)
for to in "$ROUTER 80" "$ROUTER 53" "9.9.9.9 443" "9.9.9.9 53"; do set -- $to
  nsenter -t $PID -n timeout 3 bash -c "</dev/tcp/$1/$2" 2>/dev/null && echo "$to open" || echo "$to blocked"; done
```

- **Check:** it is `running`, and the log has `event=start` and no line with `WARN` or `ERROR`. Both IDs are 101000, the capabilities are only zeros, the limit of open files is 4096, and the disk is `ro`. The memory is limited to 134217728 bytes without swap, and the processes to 16. Only `9.9.9.9 53` is open.
- **Undo:** `pct shutdown $CT`. That takes about a second and adds `event=stop` to the log.

If the router redirects all DNS to itself, `$IP` needs an exemption there, or every lookup fails: the resolver refuses answers that don't come from the name server itself.

### 7. The timer and the log

```sh
cp $DIR/dines-watch@.service $DIR/dines-watch@.timer /etc/systemd/system/
cp $DIR/dines.logrotate /etc/logrotate.d/dines
systemctl daemon-reload; systemctl enable --now dines-watch@$CT.timer
logrotate -d /etc/logrotate.d/dines
kill -9 $(lxc-info -n $CT -pH); sleep 1; pct status $CT; sleep 25; pct status $CT; tail -n 2 /var/log/dines.log
```

- **Check:** `logrotate` finds no error. After the kill the container is `stopped`, then `running`, with a new `event=start`.
- **Undo:** `systemctl disable --now dines-watch@$CT.timer; rm /etc/systemd/system/dines-watch@.service /etc/systemd/system/dines-watch@.timer /etc/logrotate.d/dines; systemctl daemon-reload`

From now on, stop the timer before you stop the container: `systemctl stop dines-watch@$CT.timer`. If a backup job covers all guests, leave this one out: the image can be built again.

### 8. Ask it from the router

On the router, which changes nothing yet:

```sh
IP=192.0.2.227
nslookup -port=5300 example.com $IP; nslookup -port=5300 dnssec-failed.org $IP
for port in 5053 5054; do nslookup -port=$port dnssec-failed.org 127.0.0.1; done
```

- **Check:** `example.com` has addresses. `dnssec-failed.org` gets `SERVFAIL` from the resolver, and from each of the fallback servers, which here listen on ports 5053 and 5054.

From any other computer, `dig -p 5300 @$IP example.com` must time out.

### 9. Put it first on the router

```sh
IP=192.0.2.227
cp /etc/config/dhcp /root/dhcp.before-dines
uci show dhcp.@dnsmasq[0] | grep -E 'server|strictorder|allservers|noresolv'
old=$(uci -q get dhcp.@dnsmasq[0].server)
uci -q delete dhcp.@dnsmasq[0].server
set -f; for s in "$IP#5300" $old; do uci add_list dhcp.@dnsmasq[0].server="$s"; done; set +f
uci set dhcp.@dnsmasq[0].strictorder=1
uci commit dhcp; /etc/init.d/dnsmasq restart; sleep 3
grep -hE '^(server|strict-order|all-servers|no-resolv)' /var/etc/dnsmasq.conf*
nslookup www.example.org 127.0.0.1; nslookup dnssec-failed.org 127.0.0.1
kill -USR1 $(pidof dnsmasq); sleep 1; logread | grep 'queries sent' | tail -n 3
```

- **Check:** the file has `strict-order`, `no-resolv`, no `all-servers`, and `server=$IP#5300` before the fallback servers. `www.example.org` has addresses. `dnssec-failed.org` has none: `nslookup` times out. The resolver has `queries sent` above 0.
- **Undo:** below. Don't copy the old file back, because it could undo other changes.

```sh
IP=192.0.2.227
for list in server doh_backup_server; do uci -q del_list dhcp.@dnsmasq[0].$list="$IP#5300"; done
uci -q delete dhcp.@dnsmasq[0].strictorder
uci commit dhcp; /etc/init.d/dnsmasq restart; sleep 3
uci show dhcp | grep 5300; nslookup example.com 127.0.0.1
```

`https-dns-proxy` copies the list to `doh_backup_server` and puts it back when it stops, so the address has to leave both.

### 10. Restart https-dns-proxy

It rewrites the server list of dnsmasq.

```sh
/etc/init.d/https-dns-proxy restart; sleep 5; uci get dhcp.@dnsmasq[0].server
/etc/init.d/https-dns-proxy stop; /etc/init.d/https-dns-proxy start; sleep 5; uci get dhcp.@dnsmasq[0].server
grep -hE '^(server|strict-order|no-resolv)' /var/etc/dnsmasq.conf*; nslookup www.example.net 127.0.0.1
```

- **Check:** `$IP#5300` is first each time, the fallback servers are still there, and the lookup works.
- **Undo:** nothing to undo. If the order is wrong, use the undo of step 9.

If `force_dns` is off, stopping `https-dns-proxy` drops the entry `/use-application-dns.net/`, and starting it doesn't bring it back. That entry tells Firefox not to turn on its own DNS over HTTPS, which would go around the router. To put it back:

```sh
uci add_list dhcp.@dnsmasq[0].server=/use-application-dns.net/; uci commit dhcp; /etc/init.d/dnsmasq restart
```

### 11. Try the fallback

On the host, stop the resolver. On the router, look up names that nobody asked before. Then start it again.

```sh
systemctl stop dines-watch@$CT.timer; pct shutdown $CT   # host
nslookup www.kernel.org 127.0.0.1; nslookup dnssec-failed.org 127.0.0.1   # router
pct start $CT; systemctl start dines-watch@$CT.timer; pct status $CT   # host
```

- **Check:** `www.kernel.org` has addresses after some seconds, and `dnssec-failed.org` has none.
- **Undo:** the last line.

## A new version

Build it as in step 1 and copy it as in step 2, but without the checks that the number and address are free. Then, on the host:

```sh
systemctl stop dines-watch@$CT.timer; pct shutdown $CT
cp /etc/pve/firewall/$CT.fw $DIR/$CT.fw; pct destroy $CT
cp $DIR/$CT.fw /etc/pve/firewall/$CT.fw
```

Create it as in step 4, wait 15 seconds, and check with `iptables -S | grep "veth${CT}i0"` that its rules are there. Go on with the commands of step 6, and then `systemctl start dines-watch@$CT.timer`. The router uses its fallback in the meantime.

## Remove everything

Do the undo of steps 9, 7, 6, 4, 5, 3 and 2, in this order. Then `rm /var/log/dines.log*` on the host.

## What was tested

On 28 December 2026, on the real host and router, with Proxmox VE 9.3.1, pve-container 6.1.30, lxc-pve 7.0.0, OpenWrt 25.12.7, dnsmasq 2.93 and https-dns-proxy 2026.05.06:

- All steps worked, with a disk on ZFS, the limits, AppArmor and the firewall. After a kill, the timer had the container running again in 18 seconds.
- The restart of https-dns-proxy kept the resolver first, and the fallback answered while the resolver was down.

**Not tested there:** a reboot of the host. A new version and removing everything only ran in the container below.

Before that, without a real host:

- `test.sh`, in Docker.
- Steps 3 to 7, a new version and removing everything, in a container with Proxmox's own programs. The cluster file system and lxcfs had stand-ins, and AppArmor was off.
- There, `lxc-start` ended without an error after a kill, so systemd's `Restart=on-failure` wouldn't notice. Hence the timer.
- A start and a slow shutdown of systemd with the timer enabled, with stand-ins for `pct` and `pve-guests`. There was no ordering cycle, and the timer didn't start anything during the shutdown.
- Steps 8 to 11 in a container with OpenWrt.

An earlier version of the image had no `/etc`, and `pct create` failed on the real host. Docker hides that mistake, because it adds the folder itself, so `test.sh` looks into the image.
