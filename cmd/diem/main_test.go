package main

import (
	"flag"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanyGoT/diembft/diemcrypto"
)

// parse returns the options for args, parsed on a fresh FlagSet.
func parse(t *testing.T, args ...string) (*options, *flag.FlagSet) {
	t.Helper()
	fs := flag.NewFlagSet("diem", flag.ContinueOnError)
	o := newOptions(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	if err := o.pickVariant(); err != nil {
		t.Fatal(err)
	}
	return o, fs
}

// TestAddresses covers what -remotes must not silently accept: a replica's
// position in the list is its ID, so a repeated or empty entry would hand two
// replicas the same identity.
func TestAddresses(t *testing.T) {
	tests := []struct {
		name    string
		flag    string
		want    []string
		wantErr bool
	}{
		{"empty", "", nil, false},
		{"blank", "  ", nil, false},
		{"plain", "a:1,b:2", []string{"a:1", "b:2"}, false},
		{"whitespace trimmed", " a:1 ,\tb:2\n", []string{"a:1", "b:2"}, false},
		{"duplicate", "a:1,b:2,a:1", nil, true},
		{"duplicate after trimming", "a:1, a:1", nil, true},
		{"empty entry", "a:1,,b:2", nil, true},
		{"trailing comma", "a:1,b:2,", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o, _ := parse(t, "-remotes", tt.flag)
			got, err := o.addresses()
			if (err != nil) != tt.wantErr {
				t.Fatalf("addresses() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if len(got) != len(tt.want) {
				t.Fatalf("addresses() = %q, want %q", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("addresses()[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// TestPickVariant covers what -benchmarks may pick, and that a state variant
// names its file.
func TestPickVariant(t *testing.T) {
	tests := []struct {
		args    []string
		name    string
		noTLS   bool
		wantErr bool
	}{
		{nil, "diem", false, false},
		{[]string{"-benchmarks", "^diem$", "-no-tls"}, "diem", true, false},
		{[]string{"-benchmarks", "^diem-notls$"}, "diem-notls", true, false},
		{[]string{"-benchmarks", "^diem-notls-state$", "-state-fresh", "f"}, "diem-notls-state", true, false},
		{[]string{"-benchmarks", "^diem-state$"}, "", false, true},
		{[]string{"-benchmarks", "^diem-state$", "-state-fresh", "f", "-state", "g"}, "", false, true},
		{[]string{"-benchmarks", "^diem-ack$"}, "", false, true},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			fs := flag.NewFlagSet("diem", flag.ContinueOnError)
			o := newOptions(fs)
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			err := o.pickVariant()
			if (err != nil) != tt.wantErr {
				t.Fatalf("pickVariant() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && (o.bench.name != tt.name || o.noTLS != tt.noTLS) {
				t.Errorf("picked %s with noTLS %v, want %s with %v", o.bench.name, o.noTLS, tt.name, tt.noTLS)
			}
		})
	}
}

// TestLocalTLS pins that -local honours -no-tls and the notls variants
// rather than run over TLS under their name.
func TestLocalTLS(t *testing.T) {
	privs, _, err := diemcrypto.GenerateKeys(4)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args []string
		tls  bool
	}{
		{nil, true},
		{[]string{"-no-tls"}, false},
		{[]string{"-benchmarks", "^diem-notls$"}, false},
	} {
		o, _ := parse(t, tt.args...)
		got, err := o.localTLS(privs)
		if err != nil {
			t.Fatal(err)
		}
		if (got != nil) != tt.tls {
			t.Errorf("%q: localTLS = %d configs, want TLS %v", tt.args, len(got), tt.tls)
		}
	}
}

// TestRole covers -clients: the replicas are the entries before the last K,
// and only they get IDs, so the clients never enter the replica set.
func TestRole(t *testing.T) {
	const remotes = "a:1,b:1,c:1,d:1,e:1,f:1"
	tests := []struct {
		name     string
		self     string
		clients  string
		replicas int
		id       uint32
		wantErr  bool
	}{
		{"no clients", "f:1", "0", 6, 6, false},
		{"replica", "b:1", "2", 4, 2, false},
		{"last replica", "d:1", "2", 4, 4, false},
		{"client", "e:1", "2", 4, 0, false},
		{"last client", "f:1", "2", 4, 0, false},
		{"one replica left", "a:1", "5", 1, 1, false},
		{"no replica left", "a:1", "6", 0, 0, true},
		{"negative", "a:1", "-1", 0, 0, true},
		{"self not listed", "g:1", "2", 0, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o, _ := parse(t, "-remotes", remotes, "-self", tt.self, "-clients", tt.clients)
			replicas, id, err := o.role()
			if (err != nil) != tt.wantErr {
				t.Fatalf("role() error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(replicas) != tt.replicas || id != tt.id {
				t.Errorf("role() = %d replicas, ID %d; want %d, %d", len(replicas), id, tt.replicas, tt.id)
			}
		})
	}
}

// TestReplicaKeysNeedsExplicitSeed pins that public-seed keys are never the
// silent default: without -keys they need -insecure-seeded-keys.
func TestReplicaKeysNeedsExplicitSeed(t *testing.T) {
	o, _ := parse(t)
	if _, _, err := o.replicaKeys(1, 4); err == nil {
		t.Fatal("replicaKeys without -keys or -insecure-seeded-keys succeeded")
	}
	o, _ = parse(t, "-insecure-seeded-keys")
	if _, _, err := o.replicaKeys(1, 4); err != nil {
		t.Fatalf("replicaKeys with -insecure-seeded-keys: %v", err)
	}
}

// TestFaultTarget pins which replica -fault-kill-after stops, and that a
// -fault-replica outside the cluster fails rather than stopping nobody.
func TestFaultTarget(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    uint32
		wantErr bool
	}{
		{"off", nil, 0, false},
		{"off ignores -fault-replica", []string{"-fault-replica=9"}, 0, false},
		{"default", []string{"-fault-kill-after=1s"}, 1, false},
		{"chosen", []string{"-fault-kill-after=1s", "-fault-replica=4"}, 4, false},
		{"zero", []string{"-fault-kill-after=1s", "-fault-replica=0"}, 0, true},
		{"past n", []string{"-fault-kill-after=1s", "-fault-replica=5"}, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o, _ := parse(t, tt.args...)
			got, err := o.faultTarget(4)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("faultTarget(4) = %d, %v; want %d, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// TestStateRejectsLocal: one -state file cannot hold the counters of every
// replica -local runs, so the run fails before any replica starts.
func TestStateRejectsLocal(t *testing.T) {
	// -time ends the run should runLocal start it anyway.
	o, _ := parse(t, "-local=4", "-time=10ms", "-state="+filepath.Join(t.TempDir(), "state"))
	if err := o.runLocal(4); err == nil {
		t.Error("runLocal accepted -state")
	}
}

// TestSweepFlags pins that every flag benchkit/cmd/sweep passes a node is
// defined; an undefined one stops the binary before it runs.
func TestSweepFlags(t *testing.T) {
	_, fs := parse(t)
	for _, name := range []string{
		"self", "remotes", "benchmarks", "workers", "payload", "time", "output",
		"rate", "interval", "stats-mode", "rate-step", "rate-step-max",
		"stream-mode", "cpuprofile", "memprofile", "verbose",
		"send-buffer", "recv-buffer",
	} {
		if fs.Lookup(name) == nil {
			t.Errorf("flag -%s is not defined", name)
		}
	}
}
