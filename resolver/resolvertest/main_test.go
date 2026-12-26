// Package resolvertest checks limits of the whole program that the frozen tests don't: A6 to A8, A11 and A14 of
// serve/DESIGN.md.
//
//	go test ./resolvertest -program $PWD/bazel-bin/resolver/resolver
//
// The tests run in a network of their own, in which a silent name server can have port 53. That needs Linux with user
// namespaces.
package resolvertest

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

var path = flag.String("program", "", "the resolver, with its whole path")

const inside = "DINES_OWN_NETWORK"

func TestMain(m *testing.M) {
	flag.Parse()
	if *path == "" {
		fmt.Println("skipped: no -program")
		return
	}
	if os.Getenv(inside) == "" {
		os.Exit(again())
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		fmt.Printf("ip: %v %s\n", err, out)
		os.Exit(1)
	}
	// It reads nothing, so questions about it stay open.
	silent, err := net.ListenPacket("udp", silentServer+":53")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	status := m.Run()
	silent.Close()
	os.Exit(status)
}

// again runs these tests in a new network.
func again() int {
	c := exec.Command("/proc/self/exe", os.Args[1:]...)
	c.Env = append(os.Environ(), inside+"=1")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	if err := c.Run(); err != nil {
		fmt.Println(err)
		return 1
	}
	return 0
}
