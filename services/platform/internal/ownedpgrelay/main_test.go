package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestRelayActivityRenewsIdleDeadline(t *testing.T) {
	for _, direction := range []string{"read", "write"} {
		t.Run(direction, func(t *testing.T) {
			t.Parallel()
			local, remote := net.Pipe()
			owned := &idleDeadlineConn{Conn: local, idle: 700 * time.Millisecond}
			done := make(chan struct{})
			go func() {
				defer close(done)
				buffer := []byte{1}
				for {
					var err error
					if direction == "read" {
						_, err = remote.Write(buffer)
					} else {
						_, err = remote.Read(buffer)
					}
					if err != nil {
						return
					}
				}
			}()
			t.Cleanup(func() { owned.Close(); remote.Close(); <-done })
			if err := owned.SetDeadline(time.Now().Add(owned.idle)); err != nil {
				t.Fatal(err)
			}
			transfer := owned.Read
			if direction == "write" {
				transfer = owned.Write
			}
			buffer := []byte{1}
			for i := 0; i < 9; i++ {
				if _, err := transfer(buffer); err != nil {
					t.Fatalf("active connection expired: %v", err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			time.Sleep(owned.idle)
			if _, err := transfer(buffer); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("idle connection error = %v", err)
			}
		})
	}
}

// PostgreSQL CancelRequest has no response: its server closes the connection
// while the requesting client still keeps stdin open waiting for that EOF.
func TestRelayServerEOFJoinsInheritedStdin(t *testing.T) {
	if os.Getenv("ZASP_RELAY_SERVER_EOF_CHILD") == "true" {
		connection, remote := net.Pipe()
		go func() { time.Sleep(50 * time.Millisecond); _ = remote.Close() }()
		if err := relay(context.Background(), os.Stdin, os.Stdout, connection); err != nil {
			t.Fatal(err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRelayServerEOFJoinsInheritedStdin$", "-test.timeout=1s")
	command.Env = append(os.Environ(), "ZASP_RELAY_SERVER_EOF_CHILD=true")
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("server EOF left inherited stdin reader running: %v\n%s", err, output)
	}
}

func TestRelayCopiesBytesAndJoinsOnCancellation(t *testing.T) {
	in, source := io.Pipe()
	sink, out := io.Pipe()
	connection, remote := net.Pipe()
	defer remote.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { relay(ctx, in, out, connection); close(done) }()
	writeDone := make(chan error, 1)
	go func() { _, err := source.Write([]byte{0, 1, 255, 9}); writeDone <- err }()
	buffer := make([]byte, 4)
	if _, err := io.ReadFull(remote, buffer); err != nil || string(buffer) != string([]byte{0, 1, 255, 9}) {
		t.Fatalf("request bytes=%v error=%v", buffer, err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	go func() { _, err := remote.Write([]byte{7, 0, 254, 8}); writeDone <- err }()
	if _, err := io.ReadFull(sink, buffer); err != nil || string(buffer) != string([]byte{7, 0, 254, 8}) {
		t.Fatalf("response bytes=%v error=%v", buffer, err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay goroutines not joined")
	}
	if _, err := source.Write([]byte{1}); err == nil {
		t.Fatal("relay stdin remained open")
	}
	if _, err := remote.Write([]byte{1}); err == nil {
		t.Fatal("relay connection remained open")
	}
}

func TestRelayJoinsOnStdinEOF(t *testing.T) {
	in, source := io.Pipe()
	sink, out := io.Pipe()
	defer sink.Close()
	connection, remote := net.Pipe()
	defer remote.Close()
	done := make(chan struct{})
	go func() { relay(context.Background(), in, out, connection); close(done) }()
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stdin EOF left relay goroutines running")
	}
	if _, err := remote.Write([]byte{1}); err == nil {
		t.Fatal("stdin EOF left database socket open")
	}
}
