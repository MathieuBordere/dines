package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

// entry is what was remembered for a name.
type entry struct {
	owner              name
	arrived, lifetime  uint64
	label, nature      byte
	answers, authority []record
}

func (e entry) validAt(now uint64) bool { return e.arrived <= now && now < e.arrived+e.lifetime }

// rank follows C8. After it come failed validation and other failures.
func (e entry) rank() int {
	if e.nature == failure {
		return 0
	}
	return []int{3, 2, 2, 1}[e.label]
}

// model has the newest entry for each key, and all that were ever added.
type model struct {
	held map[string]entry
	all  map[string][]entry
}

// answerKey says where data belongs. Only a missing name that nobody doubts goes
// for all types.
func answerKey(label, nature byte, kind uint16, n name) string {
	switch {
	case nature == failure:
		return "failure " + strconv.Itoa(int(kind)) + n.key()
	case label == unchecked:
		return "unchecked " + strconv.Itoa(int(kind)) + n.key()
	case nature == missingName && label != bogus:
		return "missing " + n.key()
	}
	return "answer " + strconv.Itoa(int(kind)) + n.key()
}

func limit(ttl uint32) uint64 {
	if ttl >= 1<<31 {
		return 0
	}
	return uint64(ttl)
}

// lifetime follows C2 to C4.
func lifetime(s step) uint64 {
	list := slices.Concat(s.answers, s.authority)
	if s.label == bogus {
		life := uint64(300)
		for _, r := range list {
			life = min(life, limit(r.ttl))
		}
		return max(life, 1)
	}
	life, hasSOA := uint64(7*24*3600), false
	for _, r := range list {
		life = min(life, limit(r.ttl))
		switch r.kind {
		case 46:
			life = min(life, limit(binary.BigEndian.Uint32(r.data[4:])))
			// Serial number arithmetic (RFC 1982): positive if the end is ahead.
			life = min(life, uint64(max(0, int32(binary.BigEndian.Uint32(r.data[8:])-uint32(s.now)))))
		case 47, 50:
			life = min(life, 3*3600)
		}
	}
	if s.nature == records {
		return life
	}
	for _, r := range s.authority {
		if r.kind == 6 {
			hasSOA = true
			life = min(life, limit(binary.BigEndian.Uint32(r.data[len(r.data)-4:])))
		}
	}
	if !hasSOA || s.nature == failure {
		return 0
	}
	return min(life, 3*3600)
}

// addition gives the entry of a step that adds something, and its key.
func addition(s step) (string, entry) {
	e := entry{
		owner: s.names[0], arrived: s.now, label: s.label, nature: s.nature,
		answers: s.answers, authority: s.authority,
	}
	switch s.letter {
	case 'A':
		e.lifetime = lifetime(s)
		return answerKey(s.label, s.nature, s.kind, s.names[0]), e
	case 'F':
		e.label, e.nature = insecure, failure
		e.lifetime = min(max(uint64(s.seconds), 1), 300)
		return answerKey(insecure, failure, s.kind, s.names[0]), e
	case 'R':
		e.label = insecure
		s.label = insecure
		e.lifetime = lifetime(s)
		return "referral " + s.names[0].key(), e
	}
	e.owner = s.names[1]
	e.lifetime = lifetime(s)
	return proofPlace(s) + s.names[1].key(), e
}

func proofPlace(s step) string {
	return "proof " + strconv.Itoa(int(s.kind)) + s.names[0].key()
}

// places gives the keys where an answer or referral can be. The closest zone
// counts, and the highest rank of an answer. Of equal ones, the first counts.
func places(s step) []string {
	if s.letter == 'a' {
		n := s.names[0]
		list := []string{answerKey(secure, records, s.kind, n), answerKey(secure, missingName, s.kind, n)}
		if s.label != 0 {
			list = append(list, answerKey(unchecked, records, s.kind, n))
		}
		return append(list, answerKey(insecure, failure, s.kind, n))
	}
	var list []string
	for i := range len(s.names[0]) + 1 {
		list = append(list, "referral "+s.names[0][i:].key())
	}
	return list
}

// find gives what the model has, and its place in the list of keys.
func (m *model) find(s step) (int, *entry) {
	if s.letter == 'p' {
		var best *entry
		for key, e := range m.held {
			if key == proofPlace(s)+e.owner.key() && e.owner.order(s.names[1]) <= 0 &&
				(best == nil || e.owner.order(best.owner) > 0) {
				best = &e
			}
		}
		if best == nil || !best.validAt(s.now) {
			return 0, nil
		}
		return 0, best
	}
	place := 0
	var best *entry
	for i, key := range places(s) {
		e, ok := m.held[key]
		if ok && e.validAt(s.now) && (best == nil || s.letter == 'a' && e.rank() > best.rank()) {
			place, best = i, &e
		}
	}
	return place, best
}

// expected writes an entry as cacheshow does, with the lifetime that is left
// (C5), and without data that this client may not have (C11).
func expected(s step, above int, e entry) []byte {
	hidden := s.letter == 'a' && s.label == 0 && e.label >= unchecked
	if hidden {
		e.nature, e.answers, e.authority = failure, nil, nil
	}
	if s.letter != 'r' {
		above = 0
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(above))
	out = binary.BigEndian.AppendUint64(out, e.arrived)
	out = binary.BigEndian.AppendUint32(out, uint32(e.lifetime))
	out = append(out, e.label, e.nature)
	for _, list := range [][]record{e.answers, e.authority} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(list)))
		for _, r := range list {
			out = binary.BigEndian.AppendUint16(r.owner.write(out), r.kind)
			out = binary.BigEndian.AppendUint32(append(out, 0, 1), uint32(e.arrived+e.lifetime-s.now))
			out = append(binary.BigEndian.AppendUint32(out, uint32(len(r.data))), r.data...)
		}
	}
	return out
}

func isAddition(s step) bool { return s.letter < 'a' }

func (m *model) add(s step, total map[string]int) bool {
	key, e := addition(s)
	old, ok := m.held[key]
	if e.lifetime == 0 || ok && old.validAt(s.now) && old.rank() > e.rank() {
		total["refused"]++
		return false
	}
	m.held[key] = e
	total["added"]++
	return true
}

// demands checks a result of a cache that has room for everything.
func (m *model) demands(s step, got result, total map[string]int) error {
	if isAddition(s) {
		if want := m.add(s, total); got.yes != want {
			return fmt.Errorf("added: %v instead of %v: %+v", got.yes, want, s)
		}
		return nil
	}
	above, e := m.find(s)
	if e == nil {
		total["missing"]++
		if got.yes {
			return errors.New("found something that isn't there")
		}
		return nil
	}
	total[map[byte]string{'a': "answers", 'r': "referrals", 'p': "proofs"}[s.letter]]++
	if s.letter == 'a' && s.label == 0 && e.label >= unchecked {
		total["hidden"]++
	}
	if want := expected(s, above, *e); !got.yes || !bytes.Equal(got.shown, want) {
		return fmt.Errorf("found %x instead of %x", got.shown, want)
	}
	return nil
}

// allows checks a result of a cache that may have forgotten things. What it
// gives must be the newest that it accepted for one of the right names.
func (m *model) allows(s step, got result, total map[string]int) error {
	if isAddition(s) {
		key, e := addition(s)
		if got.yes {
			if e.lifetime == 0 {
				return errors.New("remembered what it must not")
			}
			m.held[key] = e
		}
		return nil
	}
	if !got.yes {
		if _, e := m.find(s); e != nil {
			total["forgotten"]++
		}
		return nil
	}
	if s.letter == 'p' {
		for key, e := range m.held {
			if key == proofPlace(s)+e.owner.key() && e.owner.order(s.names[1]) <= 0 && e.validAt(s.now) &&
				bytes.Equal(got.shown, expected(s, 0, e)) {
				return nil
			}
		}
		return errors.New("found a proof that isn't there")
	}
	for i, key := range places(s) {
		if e, ok := m.held[key]; ok && e.validAt(s.now) && bytes.Equal(got.shown, expected(s, i, e)) {
			return nil
		}
	}
	return errors.New("found something that isn't there")
}

type result struct {
	yes   bool
	shown []byte
}

type reader struct{ left []byte }

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || len(r.left) < n {
		return nil, errors.New("the output ends too early")
	}
	b := r.left[:n]
	r.left = r.left[n:]
	return b, nil
}

func (r *reader) result(s step) (result, error) {
	yes, err := r.take(1)
	if err != nil || yes[0] == 0 || isAddition(s) {
		return result{yes: err == nil && yes[0] == 1}, err
	}
	start := r.left
	if _, err := r.take(18); err != nil {
		return result{}, err
	}
	for range 2 {
		count, err := r.take(4)
		if err != nil {
			return result{}, err
		}
		for range binary.BigEndian.Uint32(count) {
			for size := byte(1); size > 0; {
				b, err := r.take(1)
				if err != nil {
					return result{}, err
				}
				size = b[0]
				if _, err := r.take(int(size)); err != nil {
					return result{}, err
				}
			}
			head, err := r.take(12)
			if err != nil {
				return result{}, err
			}
			if _, err := r.take(int(binary.BigEndian.Uint32(head[8:]))); err != nil {
				return result{}, err
			}
		}
	}
	return result{true, start[:len(start)-len(r.left)]}, nil
}
