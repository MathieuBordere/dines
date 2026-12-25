// Echotest checks the echo program: UDP and TCP over both versions of IP, a
// client that is slow to read, a jump of the calendar, and SIGTERM.
//
//	echotest [-clock CLOCK] PROGRAM
//
// CLOCK is the tests' program that shifts the calendar; without it, that check
// is left out.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const timeout = 10 * time.Second

func main() {
	clock := flag.String("clock", "", "program that shifts the calendar")
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*clock, flag.Arg(0)); err != nil {
		fmt.Fprintln(os.Stderr, "echotest:", err)
		os.Exit(1)
	}
	fmt.Println("all checks passed")
}

func run(clock, program string) error {
	addresses := []string{"127.0.0.1:5300", "[::1]:5300"}
	args := append([]string{program}, addresses...)
	var offset *int64
	if clock != "" {
		dir, err := os.MkdirTemp("", "echotest")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		if err := os.Chmod(dir, 0o755); err != nil {
			return err
		}
		file := filepath.Join(dir, "offset")
		if offset, err = mapOffset(file); err != nil {
			return err
		}
		args = append([]string{clock, file}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	var warnings bytes.Buffer
	cmd.Stderr = &warnings
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer cmd.Process.Kill()
	lines := make(chan string, 100)
	go func() {
		defer close(lines)
		for s := bufio.NewScanner(stdout); s.Scan(); {
			lines <- s.Text()
		}
	}()

	if err := expect(lines, "ready"); err != nil {
		return fmt.Errorf("%w; it wrote %q", err, warnings.String())
	}
	for _, address := range addresses {
		if err := datagrams(address); err != nil {
			return fmt.Errorf("UDP at %s: %w", address, err)
		}
		if err := stream(address); err != nil {
			return fmt.Errorf("TCP at %s: %w", address, err)
		}
	}
	if clock != "" {
		atomic.StoreInt64(offset, int64(48*time.Hour))
		if err := expect(lines, "the calendar jumped by 172"); err != nil {
			return err
		}
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	if err := expect(lines, "stopping"); err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	select {
	case err := <-ended:
		if err != nil {
			return fmt.Errorf("after SIGTERM: %w", err)
		}
	case <-time.After(timeout):
		return errors.New("it keeps running after SIGTERM")
	}
	if warnings.Len() > 0 {
		return fmt.Errorf("it wrote %q", warnings.String())
	}
	return nil
}

// mapOffset creates the file with the clock's offset and maps it into memory.
// The clock maps it too, and would crash if the file were ever shorter.
func mapOffset(file string) (*int64, error) {
	f, err := os.Create(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := f.Truncate(8); err != nil {
		return nil, err
	}
	memory, err := syscall.Mmap(int(f.Fd()), 0, 8, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	return (*int64)(unsafe.Pointer(&memory[0])), nil
}

// expect waits for a line that starts with prefix.
func expect(lines <-chan string, prefix string) error {
	select {
	case line, ok := <-lines:
		if !ok {
			return fmt.Errorf("it ended before %q", prefix)
		}
		if !strings.HasPrefix(line, prefix) {
			return fmt.Errorf("got the line %q, expected %q", line, prefix)
		}
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("no line %q within %v", prefix, timeout)
	}
}

func datagrams(address string) error {
	conn, err := net.Dial("udp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	buffer := make([]byte, 65535)
	for _, size := range []int{0, 1, 512, 1232, 9000} {
		sent := random(size)
		if _, err := conn.Write(sent); err != nil {
			return err
		}
		n, err := conn.Read(buffer)
		if err != nil {
			return err
		}
		if !bytes.Equal(buffer[:n], sent) {
			return fmt.Errorf("%d bytes came back changed", size)
		}
	}
	return nil
}

// stream sends much more than the buffers of Linux hold before it reads, so
// the program has to wait for room. Another client must not notice.
func stream(address string) error {
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	sent := random(32 << 20)
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(sent)
		if err == nil {
			err = conn.(*net.TCPConn).CloseWrite()
		}
		written <- err
	}()
	time.Sleep(200 * time.Millisecond)
	if err := datagrams(address); err != nil {
		return fmt.Errorf("while another client is slow: %w", err)
	}
	received, err := io.ReadAll(conn)
	if err != nil {
		return err
	}
	if err := <-written; err != nil {
		return err
	}
	if !bytes.Equal(received, sent) {
		return fmt.Errorf("%d bytes came back as %d or changed", len(sent), len(received))
	}
	return nil
}

func random(size int) []byte {
	data := make([]byte, size)
	rand.Read(data)
	return data
}
