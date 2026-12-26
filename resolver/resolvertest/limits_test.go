package resolvertest

import (
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

const (
	soon     = 2 * time.Second
	mostTCP  = 150
	mostOpen = 64
)

func TestTheLongestRestingConnectionGivesWay(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	var all []net.Conn
	for i := range mostTCP {
		c := p.dial()
		p.send(c, question(i, known))
		p.expect(c, i, soon)
		all = append(all, c)
	}
	// Now the second one rests longest.
	time.Sleep(20 * time.Millisecond)
	p.send(all[0], question(1000, known))
	p.expect(all[0], 1000, soon)
	c := p.dial()
	p.send(c, question(1001, known))
	p.expect(c, 1001, soon)
	if !isClosed(all[1], soon) {
		t.Error("the connection that rests longest stays")
	}
	for i, c := range slices.Delete(all, 1, 2) {
		p.send(c, question(i, known))
		p.expect(c, i, soon)
	}
}

func TestBusyConnectionsStay(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	var all []net.Conn
	for range mostTCP {
		c := p.dial()
		// The same name, so that only few queries go out.
		p.send(c, append(question(1, open(0)), question(2, known)...))
		p.expect(c, 2, soon)
		all = append(all, c)
	}
	if !isClosed(p.dial(), soon) {
		t.Error("there is place for one more")
	}
	for _, c := range all {
		p.send(c, question(3, known))
		p.expect(c, 3, soon)
	}
}

func TestOneConnectionHas64OpenQuestions(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	c := p.dial()
	for i := range mostOpen - 1 {
		p.send(c, question(i, open(i)))
	}
	p.send(c, question(1000, known))
	p.expect(c, 1000, soon)
	p.send(c, question(mostOpen-1, open(mostOpen-1)))
	time.Sleep(300 * time.Millisecond)
	p.send(c, question(1001, known))
	if m, err := reply(c, soon); err == nil {
		t.Fatalf("a reply to %d while 64 questions are open", m.ID)
	}
	other := p.dial()
	p.send(other, question(1, known))
	p.expect(other, 1, soon)
	// The open ones fail, and make place.
	got := map[int]bool{}
	for range mostOpen + 1 {
		m, err := reply(c, 15*time.Second)
		if err != nil {
			t.Fatalf("after %d replies: %v", len(got), err)
		}
		if m.ID != 1001 && m.Rcode != dnstest.RcodeServFail {
			t.Errorf("a reply to %d with code %d", m.ID, m.Rcode)
		}
		got[int(m.ID)] = true
	}
	if len(got) != mostOpen+1 {
		t.Errorf("%d replies differ, of %d", len(got), mostOpen+1)
	}
}

func TestIdleConnectionsAreClosed(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	silent, asks, partial := p.dial(), p.dial(), p.dial()
	begin := time.Now()
	p.send(partial, question(1, known)[:9])
	time.Sleep(10 * time.Second)
	p.send(asks, question(1, known))
	p.expect(asks, 1, soon)
	for _, one := range []struct {
		name string
		c    net.Conn
		at   time.Duration
	}{{"silent", silent, 30 * time.Second}, {"partial", partial, 30 * time.Second}, {"asking", asks, 40 * time.Second}} {
		if isClosed(one.c, time.Until(begin.Add(one.at-time.Second))) {
			t.Errorf("the %s connection is closed after %v", one.name, time.Since(begin))
		} else if !isClosed(one.c, time.Until(begin.Add(one.at+3*time.Second))) {
			t.Errorf("the %s connection is still open after %v", one.name, time.Since(begin))
		}
	}
}

func TestLongQuestionsCloseTheConnection(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	c := p.dial()
	// Bytes after a message are ignored (P5), so this is a question of any length.
	long := func(size int) []byte {
		return dnstest.Frame(append(question(7, known)[2:], make([]byte, size-len(question(7, known))+2)...))
	}
	p.send(c, long(4096))
	if m := p.expect(c, 7, soon); m.Rcode != dnstest.RcodeNoError {
		t.Errorf("code %d for 4,096 bytes", m.Rcode)
	}
	p.send(c, long(4097))
	if !isClosed(c, soon) {
		t.Error("it accepts 4,097 bytes")
	}
}

func TestClientsThatTakeNothingAreClosed(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	c := p.dial()
	c.(*net.TCPConn).SetReadBuffer(4096)
	c.(*net.TCPConn).SetWriteBuffer(4096)
	many := []byte(strings.Repeat(string(question(1, known)), 200))
	moved := time.Now()
	for {
		c.SetWriteDeadline(time.Now().Add(20 * time.Second))
		n, err := c.Write(many)
		if err != nil {
			if timeout, is := err.(net.Error); is && timeout.Timeout() {
				t.Fatal("it stays open")
			}
			break
		}
		if n > 0 {
			moved = time.Now()
		}
	}
	if waited := time.Since(moved); waited < 8*time.Second || waited > 14*time.Second {
		t.Errorf("closed after %v", waited)
	}
	other := p.dial()
	p.send(other, question(1, known))
	p.expect(other, 1, soon)
}

func TestHalfClosedConnectionsGetTheirReplies(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	c := p.dial()
	p.send(c, append(question(1, open(1)), question(2, known)...))
	c.(*net.TCPConn).CloseWrite()
	p.expect(c, 2, soon)
	if m := p.expect(c, 1, 15*time.Second); m.Rcode != dnstest.RcodeServFail {
		t.Errorf("code %d from a silent server", m.Rcode)
	}
	if !isClosed(c, soon) {
		t.Error("it stays open")
	}
}

func TestEveryConnectionGetsItsTurn(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	many := []byte(strings.Repeat(string(question(1, known)), 500))
	for range 40 {
		c := p.dial()
		go io.Copy(io.Discard, c)
		go func() {
			for {
				if _, err := c.Write(many); err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(time.Second)
	c := p.dial()
	for i := range 20 {
		p.send(c, question(i, known))
		p.expect(c, i, soon)
	}
}

func TestRepliesFitOnePacket(t *testing.T) {
	t.Parallel()
	for _, one := range []struct {
		host string
		most int
	}{{"127.0.0.1", 1472}, {"::1", 1452}} {
		p := startAt(t, one.host, *path, 0, "").ready()
		c, err := net.Dial("udp", p.address)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for _, size := range []int{one.most, one.most + 1} {
			for _, accepts := range []int{4096, one.most, one.most - 1} {
				name := dnstest.MustName(sized(size))
				q := dnstest.Msg{ID: 7, Flags: 0x100, EDNS: &dnstest.EDNS{Size: uint16(accepts)}}
				q.Question = []dnstest.Question{{Name: name, Type: dnstest.TypeTXT, Class: dnstest.ClassIN}}
				if _, err := c.Write(q.Pack()); err != nil {
					t.Fatal(err)
				}
				c.SetReadDeadline(time.Now().Add(soon))
				b := make([]byte, 65535)
				n, err := c.Read(b)
				if err != nil {
					t.Fatalf("%s, %d bytes: %v", one.host, size, err)
				}
				m, err := dnstest.Unpack(b[:n])
				if err != nil {
					t.Fatal(err)
				}
				isCut := m.Flags&dnstest.FlagTC != 0
				if size <= min(one.most, accepts) {
					if isCut || n != size || len(m.Answer) != 1 {
						t.Errorf("%s: %d of %d bytes and TC %v for a client that accepts %d", one.host, n, size, isCut, accepts)
					}
				} else if !isCut || len(m.Answer) != 0 {
					t.Errorf("%s: no TC for %d bytes and a client that accepts %d", one.host, size, accepts)
				}
			}
		}
	}
}

func TestFilesAreLimited(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 210, "").ready()
	if !strings.Contains(p.output(), "level=WARN event=few-open-files limit=210 wanted=2200\n") {
		t.Errorf("no warning: %s", p.output())
	}
	c := p.dial()
	for i := range 40 {
		p.send(c, question(i, open(i)))
	}
	// There are files for 10 queries. The others fail at once.
	for range 25 {
		m, err := reply(c, soon)
		if err != nil {
			t.Fatal(err)
		}
		if m.Rcode != dnstest.RcodeServFail {
			t.Errorf("code %d", m.Rcode)
		}
	}
	files, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", p.command.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) > 7+1+10 {
		t.Errorf("%d open files", len(files))
	}
	for range mostTCP - 1 {
		c := p.dial()
		p.send(c, question(1, known))
		p.expect(c, 1, soon)
	}

	if few := start(t, *path, 200, ""); few.status() == 0 || !strings.Contains(few.output(), "level=ERROR") {
		t.Errorf("it runs without files for queries: %s", few.output())
	}
}

// used gives the processor time of the program.
func (p *program) used() time.Duration {
	p.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", p.command.Process.Pid))
	if err != nil {
		p.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(b), ") ")
	f := strings.Fields(rest)
	user, _ := strconv.Atoi(f[11])
	system, _ := strconv.Atoi(f[12])
	return time.Duration(user+system) * 10 * time.Millisecond
}

// Files that the program inherits take those that it keeps for clients. It has to wait for others then, without using
// up the processor.
func TestItRestsWithoutFiles(t *testing.T) {
	t.Parallel()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	p := start(t, *path, 201, "", slices.Repeat([]*os.File{null}, 100)...).ready()
	var all []net.Conn
	for range 120 {
		all = append(all, p.dial())
	}
	last := all[len(all)-1]
	p.send(last, question(1, known))
	before := p.used()
	if _, err := reply(last, 3*time.Second); err == nil {
		t.Fatal("there are files for all connections")
	}
	if used := p.used() - before; used > 300*time.Millisecond {
		t.Errorf("it used %v of 3 seconds", used)
	}
	for _, c := range all[:60] {
		c.Close()
	}
	p.expect(last, 1, 2*soon)
}

func TestTheLog(t *testing.T) {
	t.Parallel()
	p := start(t, *path, 0, "").ready()
	if got := p.stop(); got != 0 {
		t.Errorf("status %d after SIGTERM", got)
	}
	want := "level=INFO event=start listen=" + p.address + "\nlevel=WARN event=no-validation\nlevel=INFO event=stop\n"
	if p.output() != want {
		t.Errorf("%q instead of %q", p.output(), want)
	}
	// Algorithm 3 isn't supported, so this anchor doesn't count.
	p = start(t, *path, 0, "trust-anchor . IN DS 1 3 2 "+strings.Repeat("00", 32)+"\n").ready()
	time.Sleep(100 * time.Millisecond)
	if !strings.Contains(p.output(), "event=no-validation") {
		t.Errorf("no warning about an anchor that doesn't count: %q", p.output())
	}
	p = start(t, *path, 0, "ipv7 yes\n")
	if p.status() == 0 || p.output() != "level=ERROR event=invalid-config line=5 why=\"unknown setting\"\n" {
		t.Errorf("a mistake gives status %d and %q", p.status(), p.output())
	}
}
