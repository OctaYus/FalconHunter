package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// resetAbort re-arms the abort switch. Production code aborts a scan exactly
// once per process, so only tests need this.
func resetAbort() {
	abortOnce = sync.Once{}
	abortCh = make(chan struct{})
}

func TestDirSizeCountsRegularFilesRecursively(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "a.txt"), make([]byte, 100), 0644)
	os.MkdirAll(filepath.Join(root, "sub", "deep"), 0755)
	os.WriteFile(filepath.Join(root, "sub", "b.txt"), make([]byte, 250), 0644)
	os.WriteFile(filepath.Join(root, "sub", "deep", "c.txt"), make([]byte, 1), 0644)

	if got := dirSize(root); got != 351 {
		t.Fatalf("dirSize = %d, want 351", got)
	}
	if got := dirSize(filepath.Join(root, "does-not-exist")); got != 0 {
		t.Fatalf("missing dir should total 0, got %d", got)
	}
}

// TestMain doubles as a stand-in for `sleep`: with sleeperEnv set, the test
// binary just blocks. That keeps the abort test hermetic instead of depending
// on a sleep(1) binary, which native Windows does not have.
const sleeperEnv = "FALCON_TEST_SLEEPER"

func TestMain(m *testing.M) {
	if os.Getenv(sleeperEnv) != "" {
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestAbortKillsCommandRunningWithoutTimeout(t *testing.T) {
	defer resetAbort()
	t.Setenv(sleeperEnv, "1") // inherited by the child we spawn below

	errCh := make(chan error, 1)
	go func() {
		// timeout 0 = no wall-clock cap: only an abort can end this.
		_, _, err := run(0, os.Args[0])
		errCh <- err
	}()

	time.Sleep(500 * time.Millisecond) // let the child actually start
	abortScan("test")

	select {
	case err := <-errCh:
		if err != errAborted {
			t.Fatalf("err = %v, want errAborted", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("abort did not kill an untimed command")
	}
}

func TestRunnersRefuseToStartAfterAbort(t *testing.T) {
	defer resetAbort()
	abortScan("test")

	if _, _, err := run(time.Minute, os.Args[0]); err != errAborted {
		t.Fatalf("run err = %v, want errAborted", err)
	}
	if _, _, err := runWithStdin(time.Minute, nil, os.Args[0]); err != errAborted {
		t.Fatalf("runWithStdin err = %v, want errAborted", err)
	}
	if err := runInherit(time.Minute, os.Args[0]); err != errAborted {
		t.Fatalf("runInherit err = %v, want errAborted", err)
	}
}

func TestRunPhaseSkipsRemainingPhasesAfterAbort(t *testing.T) {
	defer resetAbort()
	state := newScanState(t.TempDir(), false)
	abortScan("test")

	ran := false
	failed := runPhase(state, "urls", func() { ran = true })
	if ran {
		t.Fatal("phase body ran after abort")
	}
	if !failed {
		t.Fatal("aborted phase should report failure")
	}
	if state.isDone("urls") {
		t.Fatal("aborted phase must not be marked done (so -resume retries it)")
	}
}
