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
// wait for every client to be done would fail its last calls. The replicas
// count the commands they commit and leave timing them to the clients. They
// run diem-state over a leftover state file, which a fresh run must not read.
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

	for i := range addrs {
		data, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%d.binpb", i)))
		if err != nil {
			t.Fatal(err)
		}
		rep, err := benchkit.DecodeReport(data)
		if err != nil {
			t.Fatal(err)
		}
		res := rep.GetResults()[0]
		if got := res.GetConfig().GetNumNodes(); got != replicas+clients {
			t.Errorf("node %d: result for %d nodes, want %d as sweep counts them", i+1, got, replicas+clients)
		}
		mode := res.GetConfig().GetMeasurementMode()
		if i < replicas {
			if mode != benchkit.MeasurementMode_SERVER_MEASURED || res.GetTotalOps() == 0 || res.GetThroughput() == 0 ||
				res.GetAllocsPerOp() == 0 || len(res.GetLatencies()) != 0 {
				t.Errorf("replica %d: %v, %d ops at %.0f/s, %d allocs/op, %d latencies; want server-measured ops with their allocations and no latencies",
					i+1, mode, res.GetTotalOps(), res.GetThroughput(), res.GetAllocsPerOp(), len(res.GetLatencies()))
			}
			continue
		}
		if mode != benchkit.MeasurementMode_CLIENT_MEASURED || res.GetTotalOps() == 0 || res.GetFailedOps() != 0 {
			t.Errorf("client %d: %v, %d ops, %d failed; want client-measured, some and none failed", i-replicas+1, mode, res.GetTotalOps(), res.GetFailedOps())
		}
	}
}
