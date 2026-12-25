// Some scenarios are signed with 512-bit RSA keys, which Go rejects by default.
//
//go:debug rsa1024min=0

package recurse_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MathieuBordere/recurse"
	"github.com/MathieuBordere/recurse/internal/dnstest"
)

// scenarioCount guards against scenarios going missing.
const scenarioCount = 173

func TestScenarios(t *testing.T) {
	files, err := filepath.Glob("testdata/scenarios/*/*.rpl")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != scenarioCount {
		t.Fatalf("found %d scenarios, expected %d", len(files), scenarioCount)
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".rpl"), func(t *testing.T) {
			t.Parallel()
			f, err := os.Open(file)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			s, err := dnstest.ParseScenario(f)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) { runScenario(t, s) })
		})
	}
}

// usesDSA reports whether a trust anchor in the form "name ttl class DS tag
// algorithm ..." relies on DSA.
func usesDSA(anchor string) bool {
	f := strings.Fields(anchor)
	i := slices.Index(f, "DS")
	return i >= 0 && len(f) > i+2 && (f[i+2] == "3" || f[i+2] == "DSA")
}

// runScenario runs inside a synctest bubble, whose clock starts in 2000 and
// jumps ahead whenever everything is waiting.
func runScenario(t *testing.T, s *dnstest.Scenario) {
	start := s.Config.Start
	if start.IsZero() {
		start = dnstest.DefaultStart
	}
	time.Sleep(time.Until(start))

	client := netip.MustParseAddr("192.0.2.200")
	internet := s.NewInternet()
	r, err := recurse.New(recurse.Config{
		RootServers:              s.Config.RootServers,
		TrustAnchors:             s.Config.TrustAnchors,
		InsecureDomains:          s.Config.InsecureDomains,
		DisableQNAMEMinimisation: s.Config.NoMinimisation,
		AllowPrivateServers:      true,
		AllowDSA:                 slices.ContainsFunc(s.Config.TrustAnchors, usesDSA),
		AllowedClients:           []netip.Prefix{netip.PrefixFrom(client, 32)},
		Transport:                internet,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	err = s.Run(t.Context(), internet, func(ctx context.Context, query []byte) []byte {
		return r.Resolve(ctx, client, "udp", query)
	})
	if err != nil {
		t.Error(err)
	}
}
