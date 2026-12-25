package recurse_test

import (
	"context"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MathieuBordere/recurse"
	"github.com/MathieuBordere/recurse/internal/dnstest"
)

// TestAttacks is not parallel, because it measures processor time.
func TestAttacks(t *testing.T) {
	for _, attack := range dnstest.Attacks {
		t.Run(attack.Name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(time.Until(dnstest.DefaultStart))
				w := dnstest.NewWorld(time.Now())
				client := netip.MustParseAddr("192.0.2.200")
				r, err := recurse.New(recurse.Config{
					RootServers:    []netip.Addr{dnstest.RootAddr},
					TrustAnchors:   []string{w.Root.Anchor()},
					AllowedClients: []netip.Prefix{netip.PrefixFrom(client, 32)},
					Transport:      w,
				})
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				resolve := func(ctx context.Context, query []byte) []byte {
					return r.Resolve(ctx, client, "udp", query)
				}
				dnstest.RunAttack(t, attack, w, resolve, time.Sleep, processorTime)
			})
		})
	}
}

// processorTime returns the processor time used by this process.
func processorTime() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		panic(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
