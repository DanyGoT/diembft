package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relab/gorums/benchkit"
)

// freeAddrs returns n loopback addresses that were free a moment ago.
func freeAddrs(t *testing.T, n int) []string {
	t.Helper()
	addrs := make([]string, n)
	for i := range addrs {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addrs[i] = l.Addr().String()
		_ = l.Close()
	}
	return addrs
}

// TestReplicasWaitForClients runs four replicas and two -clients clients on
// loopback, the second client started late, as sweep's ssh launches can be.
// Its window then ends after the replicas' own -time, so replicas that did not
// wait for every client to be done would fail its last calls. Only the
// clients write a result. The replicas run diem-state over a leftover state
// file, which a fresh run must not read.
func TestReplicasWaitForClients(t *testing.T) {
	const replicas, clients = 4, 2
	const late = 700 * time.Millisecond
	addrs := freeAddrs(t, replicas+clients)
	dir := t.TempDir()
	errs := make(chan error, len(addrs))
	for i, addr := range addrs {
		args := []string{"-self", addr, "-remotes", strings.Join(addrs, ","), "-clients", fmt.Sprint(clients),
			"-insecure-seeded-keys", "-ack", "-workers", "2", "-time", "1s", "-output", filepath.Join(dir, fmt.Sprintf("%d.binpb", i)),
			"-benchmarks", "^diem-state$", "-state-fresh", filepath.Join(dir, fmt.Sprintf("%d.state", i))}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.state", i)), []byte("left over"), 0o600); err != nil {
			t.Fatal(err)
		}
		var delay time.Duration
		if i == len(addrs)-1 {
			delay = late
		}
		o, _ := parse(t, args...)
		go func() {
			time.Sleep(delay)
			errs <- o.runOne()
		}()
	}
	for range addrs {
		if err := <-errs; err != nil {
			t.Errorf("node: %v", err)
		}
	}

	for i := range replicas {
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%d.binpb", i))); err == nil {
			t.Errorf("replica %d wrote a result", i+1)
		}
	}
	for i := replicas; i < len(addrs); i++ {
		data, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%d.binpb", i)))
		if err != nil {
			t.Fatal(err)
		}
		rep, err := benchkit.DecodeReport(data)
		if err != nil {
			t.Fatal(err)
		}
		res := rep.GetResults()[0]
		if res.GetTotalOps() == 0 || res.GetFailedOps() != 0 {
			t.Errorf("client %d: %d ops, %d failed; want some and none failed", i-replicas+1, res.GetTotalOps(), res.GetFailedOps())
		}
	}
}
