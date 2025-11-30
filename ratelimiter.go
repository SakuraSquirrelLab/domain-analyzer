package main

import (
	"sync"
	"time"
)

type RateLimiter struct {
	mu       sync.Mutex
	lastCall map[string]time.Time
	delay    time.Duration
}

func NewRateLimiter(concurrency int) *RateLimiter {
	return &RateLimiter{
		lastCall: make(map[string]time.Time),
		delay:    time.Second,
	}
}

func (r *RateLimiter) Wait(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if last, ok := r.lastCall[host]; ok {
		elapsed := time.Since(last)
		if elapsed < r.delay {
			time.Sleep(r.delay - elapsed)
		}
	}

	r.lastCall[host] = time.Now()
}
