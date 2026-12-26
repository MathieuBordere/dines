// Cryptotest checks the resolver's crypto against Go's, with the program
// cryptoshow.
//
//	cryptotest [-seed N] [-count N] [-wycheproof] CRYPTOSHOW
//
// It asks for the digests of data of every size up to 300 bytes, which covers
// all ways to pad, and of random data up to 100,000 bytes. Then it asks about
// right, forged and malformed signatures of RSA, ECDSA and Ed25519,
// and measures the slowest checks. With -wycheproof it also downloads the
// tests of Project Wycheproof and asks about those.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	seed := flag.Uint64("seed", 1, "seed of the random data")
	count := flag.Int("count", 300, "number of random pieces of data for each hash")
	online := flag.Bool("wycheproof", false, "download the tests of Project Wycheproof, and ask about them too")
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	random := rand.New(rand.NewPCG(*seed, 0))
	questions := slices.Concat(digests(random, *count), rsaQuestions(*seed, *count), ecdsaQuestions(*seed, *count),
		ed25519Questions(*seed, *count))
	if *online {
		found, err := wycheproofQuestions()
		if err != nil {
			fail(err)
		}
		fmt.Println(len(found), "tests are from Project Wycheproof")
		questions = append(questions, found...)
	}
	if err := run(flag.Arg(0), questions); err != nil {
		fail(err)
	}
	// Alone, so that nothing else slows it down.
	if err := measure(flag.Arg(0), random); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "cryptotest:", err)
	os.Exit(1)
}

type question struct {
	about string
	bytes []byte
	want  []byte
}

// run shares the questions between several copies of the program.
func run(show string, questions []question) error {
	copies := runtime.GOMAXPROCS(0)
	shares := make([][]question, copies)
	for i, q := range questions {
		shares[i%copies] = append(shares[i%copies], q)
	}
	errs := make([]error, copies)
	var group sync.WaitGroup
	for i, share := range shares {
		group.Go(func() { _, errs[i] = answer(show, share) })
	}
	group.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Println(len(questions), "answers are as expected")
	return nil
}

// answer compares the answers, and gives the processor time that they took.
func answer(show string, questions []question) (time.Duration, error) {
	var input []byte
	for _, q := range questions {
		input = append(input, q.bytes...)
	}
	command := exec.Command(show)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	output, err := command.Output()
	if err != nil {
		return 0, fmt.Errorf("%s: %w", show, err)
	}
	for _, q := range questions {
		if len(output) < len(q.want) {
			return 0, fmt.Errorf("%s: no answer", q.about)
		}
		if got := output[:len(q.want)]; !bytes.Equal(got, q.want) {
			return 0, fmt.Errorf("%s: got %x, want %x", q.about, got, q.want)
		}
		output = output[len(q.want):]
	}
	if len(output) > 0 {
		return 0, fmt.Errorf("%d bytes too many", len(output))
	}
	return command.ProcessState.UserTime() + command.ProcessState.SystemTime(), nil
}

// measure prints how long the most expensive checks take. One question may
// cost 60 of them.
func measure(show string, random *rand.Rand) error {
	const checks = 60
	for _, slow := range slowest(random) {
		took, err := answer(show, slices.Repeat([]question{slow}, checks))
		if err != nil {
			return err
		}
		fmt.Printf("%d checks: %v of processor time for %s\n", checks, took.Round(time.Millisecond), slow.about)
	}
	return nil
}

func slowest(random *rand.Rand) []question {
	var out []question
	hash, text := rsaHashes[2], randomBytes(random, 100)
	for _, exponent := range []int64{65537, 1<<40 - 1} {
		key := newKey(random, 4096, big.NewInt(exponent))
		about := fmt.Sprintf("RSA with 4096 bits and exponent %d", exponent)
		out = append(out, ask(about, hash.algorithm, key.record(), text, key.sign(padded(key.size(), hash.prefix, hash.sum(text))), true))
	}
	for _, kind := range ecdsaKinds {
		private := randomBelow(random, kind.curve.Params().N)
		x, y := kind.curve.ScalarBaseMult(private.Bytes())
		r, s := kind.sign(private, randomBelow(random, kind.curve.Params().N), kind.sum(text))
		out = append(out, ask(kind.curve.Params().Name, kind.algorithm, kind.two(x, y), text, kind.two(r, s), true))
	}
	private := ed25519.NewKeyFromSeed(randomBytes(random, 32))
	return append(out, ask("Ed25519", 15, private.Public().(ed25519.PublicKey), text, ed25519.Sign(private, text), true))
}

func part(data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
}

func digests(random *rand.Rand, count int) []question {
	var out []question
	add := func(size int) {
		data := randomBytes(random, size)
		one, two, four, long := sha1.Sum(data), sha256.Sum256(data), sha512.Sum384(data), sha512.Sum512(data)
		for _, hash := range []struct {
			kind byte
			want []byte
		}{{1, one[:]}, {2, two[:]}, {4, four[:]}, {0, long[:]}} {
			about := fmt.Sprintf("digest %d of %d bytes", hash.kind, size)
			out = append(out, question{about, append([]byte{'H', hash.kind}, part(data)...), hash.want})
		}
	}
	for size := range 301 {
		add(size)
	}
	for range count {
		add(random.IntN(100001))
	}
	for _, kind := range []byte{3, 5, 6, 255} {
		out = append(out, question{fmt.Sprintf("the unknown digest %d", kind), append([]byte{'H', kind}, part([]byte{1})...), nil})
	}
	return out
}

// together makes the questions of all parts at the same time. Each part has its
// own random numbers, so a seed always gives the same questions.
func together(seed uint64, parts []func(*rand.Rand) []question) []question {
	made := make([][]question, len(parts))
	var next atomic.Int64
	var group sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		group.Go(func() {
			for i := next.Add(1) - 1; i < int64(len(parts)); i = next.Add(1) - 1 {
				made[i] = parts[i](rand.New(rand.NewPCG(seed, uint64(i)+1)))
			}
		})
	}
	group.Wait()
	return slices.Concat(made...)
}
