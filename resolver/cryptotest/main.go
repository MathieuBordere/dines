// Cryptotest checks the resolver's crypto against Go's, with the program
// cryptoshow.
//
//	cryptotest [-seed N] [-count N] CRYPTOSHOW
//
// It asks for the digests of data of every size up to 300 bytes, which covers
// all ways to pad, and of random data up to 100,000 bytes.
package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
)

func main() {
	seed := flag.Uint64("seed", 1, "seed of the random data")
	count := flag.Int("count", 300, "number of random pieces of data for each hash")
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	random := rand.New(rand.NewPCG(*seed, 0))
	if err := run(flag.Arg(0), digests(random, *count)); err != nil {
		fmt.Fprintln(os.Stderr, "cryptotest:", err)
		os.Exit(1)
	}
}

type question struct {
	about string
	bytes []byte
	want  []byte
}

func run(show string, questions []question) error {
	var input []byte
	for _, q := range questions {
		input = append(input, q.bytes...)
	}
	command := exec.Command(show)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	output, err := command.Output()
	if err != nil {
		return fmt.Errorf("%s: %w", show, err)
	}
	for _, q := range questions {
		if len(output) < len(q.want) {
			return fmt.Errorf("%s: no answer", q.about)
		}
		if got := output[:len(q.want)]; !bytes.Equal(got, q.want) {
			return fmt.Errorf("%s: got %x, want %x", q.about, got, q.want)
		}
		output = output[len(q.want):]
	}
	if len(output) > 0 {
		return fmt.Errorf("%d bytes too many", len(output))
	}
	fmt.Println(len(questions), "answers are as expected")
	return nil
}

func part(data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
}

func digests(random *rand.Rand, count int) []question {
	var out []question
	add := func(size int) {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(random.Uint32())
		}
		one, two, three, five := sha1.Sum(data), sha256.Sum256(data), sha512.Sum384(data), sha512.Sum512(data)
		for _, hash := range []struct {
			kind byte
			want []byte
		}{{1, one[:]}, {2, two[:]}, {4, three[:]}, {5, five[:]}} {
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
	return out
}
