package main

import (
	"context"
	"testing"
	"time"
)

func TestWatchQueueChecksAtStartupAndOnNotification(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wake := make(chan struct{}, 1)
	passes := make(chan struct{}, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchQueue(ctx, time.Hour, wake, func(context.Context) error {
			passes <- struct{}{}
			return nil
		})
	}()
	awaitPass := func() {
		t.Helper()
		select {
		case <-passes:
		case <-ctx.Done():
			t.Fatal("expected a permission projection pass")
		}
	}
	awaitPass()
	wake <- struct{}{}
	awaitPass()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("projector did not stop after cancellation")
	}
}

func TestWatchQueuePollsWithoutNotifications(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	passes := 0
	watchQueue(ctx, 10*time.Millisecond, nil, func(context.Context) error {
		passes++
		if passes == 2 {
			cancel()
		}
		return nil
	})
	if passes != 2 {
		t.Fatalf("expected an initial pass and a fallback poll, got %d", passes)
	}
}
