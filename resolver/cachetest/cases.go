package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
)

// cases has one situation for each rule, with results that don't come from the
// model.
func cases(show string) error {
	www, zone := name{"www", "example", "test"}, name{"example", "test"}
	address := func(ttl uint32) []record { return []record{{www, 1, ttl, []byte{192, 0, 2, 1}}} }
	soa := func(ttl, minimum uint32) record {
		return record{zone, 6, ttl, binary.BigEndian.AppendUint32(make([]byte, 18), minimum)}
	}
	signature := func(ttl, original, end uint32) record {
		data := binary.BigEndian.AppendUint32([]byte{0, 1, 8, 3}, original)
		data = binary.BigEndian.AppendUint32(data, end)
		return record{www, 46, ttl, append(data, 0, 0, 0, 0, 1, 2, 0, 7)}
	}
	add := func(now uint64, label, nature byte, answers, authority []record) step {
		return step{letter: 'A', now: now, kind: 1, label: label, nature: nature, names: []name{www}, answers: answers, authority: authority}
	}
	ask := func(now uint64, kind uint16, cd byte) step {
		return step{letter: 'a', now: now, kind: kind, label: cd, names: []name{www}}
	}
	referral := func(now uint64, ttl uint32) step {
		return step{letter: 'R', now: now, names: []name{zone}, answers: []record{{zone, 1, ttl, []byte{192, 0, 2, 53}}}}
	}
	towards := func(now uint64, n name) step { return step{letter: 'r', now: now, names: []name{n}} }
	fail := func(now uint64, seconds uint32) step {
		return step{letter: 'F', now: now, kind: 1, seconds: seconds, names: []name{www}}
	}
	for _, c := range []struct {
		about string
		steps []step
		want  string // for each step whether it adds or finds something
	}{
		{"C1: until the TTL is over", []step{add(100, 1, 0, address(60), nil), ask(100, 1, 0), ask(159, 1, 0), ask(160, 1, 0)}, "1110"},
		{"C1: not before it arrived", []step{add(100, 1, 0, address(60), nil), ask(99, 1, 0)}, "10"},
		{"C2: a TTL of 0", []step{add(100, 1, 0, address(0), nil), ask(100, 1, 0)}, "00"},
		{"C2: the highest bit", []step{add(100, 1, 0, address(1<<31), nil)}, "0"},
		{"C2: seven days", []step{add(100, 1, 0, address(9000000), nil), ask(604899, 1, 0), ask(604900, 1, 0)}, "110"},
		{"C2: the end of a signature", []step{add(100, 0, 0, append(address(600), signature(600, 600, 130)), nil), ask(129, 1, 0), ask(130, 1, 0)}, "110"},
		{"C2: the end of a signature after 2106", []step{add(1<<32-10, 0, 0, append(address(600), signature(600, 600, 20)), nil), ask(1<<32+19, 1, 0), ask(1<<32+20, 1, 0)}, "110"},
		{"C2: the original TTL", []step{add(100, 0, 0, append(address(600), signature(600, 30, 9999)), nil), ask(129, 1, 0), ask(130, 1, 0)}, "110"},
		{"C2: a signature that ended", []step{add(100, 0, 0, append(address(600), signature(600, 600, 100)), nil)}, "0"},
		{"C3: the minimum of the SOA record", []step{add(100, 1, 1, nil, []record{soa(600, 40)}), ask(139, 1, 0), ask(140, 1, 0)}, "110"},
		{"C3: the TTL of the SOA record", []step{add(100, 1, 1, nil, []record{soa(40, 600)}), ask(139, 1, 0), ask(140, 1, 0)}, "110"},
		{"C3: three hours", []step{add(100, 1, 1, nil, []record{soa(90000, 90000)}), ask(10899, 1, 0), ask(10900, 1, 0)}, "110"},
		{"C3: no SOA record", []step{add(100, 1, 1, nil, nil), ask(100, 1, 0)}, "00"},
		{"C3: a missing type is for one type", []step{add(100, 1, 1, nil, []record{soa(60, 60)}), ask(101, 1, 0), ask(101, 28, 0)}, "110"},
		{"C3: a missing name is for all types", []step{add(100, 1, 2, nil, []record{soa(60, 60)}), ask(101, 1, 0), ask(101, 28, 0)}, "111"},
		{"C4: a failure of a second", []step{fail(100, 0), ask(100, 1, 0), ask(101, 1, 0)}, "110"},
		{"C4: a failure of five minutes", []step{fail(100, 9000), ask(399, 1, 0), ask(400, 1, 0)}, "110"},
		{"C4: failed validation", []step{add(100, 3, 0, append(address(9000), signature(9000, 9000, 50)), nil), ask(399, 1, 0), ask(400, 1, 0)}, "110"},
		{"C8: insecure data doesn't replace secure data", []step{add(100, 0, 0, address(60), nil), add(101, 1, 0, address(600), nil), ask(160, 1, 0), add(160, 1, 0, address(600), nil), ask(161, 1, 0)}, "10011"},
		{"C8: secure data replaces insecure data", []step{add(100, 1, 0, address(600), nil), add(101, 0, 0, address(60), nil), ask(160, 1, 0), ask(161, 1, 0)}, "1110"},
		{"C8: failed validation replaces nothing better", []step{add(100, 1, 0, address(60), nil), add(101, 3, 0, address(60), nil)}, "10"},
		{"C9: a referral is no answer", []step{referral(100, 60), {letter: 'a', now: 101, kind: 1, label: 1, names: []name{zone}}, towards(101, www), towards(160, www)}, "1010"},
		{"C10: the child doesn't extend a referral", []step{referral(100, 60), {letter: 'A', now: 101, kind: 1, names: []name{zone}, answers: []record{{zone, 1, 9000, []byte{192, 0, 2, 53}}}}, towards(159, www), towards(160, www)}, "1110"},
		{"C11: unchecked data needs CD", []step{add(100, 2, 0, address(60), nil), ask(101, 1, 0), ask(101, 1, 1)}, "101"},
	} {
		got, err := outcome(show, c.steps)
		if err != nil {
			return fmt.Errorf("%s: %w", c.about, err)
		}
		if got != c.want {
			return fmt.Errorf("%s: %s instead of %s", c.about, got, c.want)
		}
	}
	for _, label := range []byte{insecure, bogus} {
		missing, answer := add(100, secure, missingName, nil, []record{soa(60, 60)}), add(100, label, records, address(600), nil)
		for _, steps := range [][]step{{missing, answer}, {answer, missing}} {
			if err := ranks(show, append(steps, ask(101, 1, 0))); err != nil {
				return err
			}
		}
	}
	return hides(show, add(100, 3, 0, address(60), nil), ask(110, 1, 0), ask(110, 1, 1))
}

func outcome(show string, steps []step) (string, error) {
	results, err := results(show, steps)
	out := ""
	for _, r := range results {
		out += map[bool]string{true: "1", false: "0"}[r.yes]
	}
	return out, err
}

func results(show string, steps []step) ([]result, error) {
	input := binary.BigEndian.AppendUint32(nil, 1<<20)
	for _, s := range steps {
		input = s.write(input)
	}
	command := exec.Command(show)
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if err != nil {
		return nil, err
	}
	r := &reader{left: output}
	var all []result
	for _, s := range steps {
		one, err := r.result(s)
		if err != nil {
			return nil, err
		}
		all = append(all, one)
	}
	return all, nil
}

// ranks checks that lower data doesn't come before a secure proof that the name
// is missing, whichever of the two was added first.
func ranks(show string, steps []step) error {
	got, err := results(show, steps)
	if err != nil {
		return err
	}
	last := got[2].shown
	if !got[0].yes || !got[1].yes || len(last) < 18 || last[16] != secure || last[17] != missingName {
		return errors.New("C8: lower data hides higher data with another key")
	}
	return nil
}

// hides checks that data that failed validation is a failure without records,
// unless the client sets CD.
func hides(show string, add, without, with step) error {
	got, err := results(show, []step{add, without, with})
	if err != nil {
		return err
	}
	// After the 4 bytes for a referral come 8 for the arrival, 4 for the
	// lifetime, the label, the nature and two numbers of records.
	if s := got[1].shown; len(s) != 26 || s[16] != bogus || s[17] != failure || !bytes.Equal(s[18:], make([]byte, 8)) {
		return errors.New("C11: bogus data reaches a client without CD")
	}
	if s := got[2].shown; len(s) <= 26 || s[17] != records || !bytes.Contains(s, []byte{0, 0, 0, 50, 0, 0, 0, 4, 192, 0, 2, 1}) {
		return errors.New("C5, C11: a client with CD doesn't get the data with the TTL that is left")
	}
	return nil
}
