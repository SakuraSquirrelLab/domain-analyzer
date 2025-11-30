package main

import (
	"os"
	"testing"
	"time"
)

func TestCacheSetGet(t *testing.T) {
	cacheDir := "/tmp/test-cache-" + time.Now().Format("20060102150405")
	defer os.RemoveAll(cacheDir)

	cache, err := NewCache(cacheDir, time.Hour)
	if err != nil {
		t.Fatalf("Failed to create cache: %v", err)
	}

	type testData struct {
		Name  string
		Value int
	}

	data := testData{Name: "test", Value: 42}

	err = cache.Set("test-key", data)
	if err != nil {
		t.Fatalf("Failed to set cache: %v", err)
	}

	var retrieved testData
	found := cache.Get("test-key", &retrieved)

	if !found {
		t.Error("Expected to find cached data")
	}

	if retrieved.Name != data.Name || retrieved.Value != data.Value {
		t.Errorf("Retrieved data mismatch: got %+v, want %+v", retrieved, data)
	}
}

func TestCacheExpiry(t *testing.T) {
	cacheDir := "/tmp/test-cache-expiry-" + time.Now().Format("20060102150405")
	defer os.RemoveAll(cacheDir)

	cache, err := NewCache(cacheDir, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("Failed to create cache: %v", err)
	}

	data := "test-value"
	cache.Set("expiry-test", data)

	var retrieved string
	if !cache.Get("expiry-test", &retrieved) {
		t.Error("Expected to find fresh cache entry")
	}

	time.Sleep(200 * time.Millisecond)

	if cache.Get("expiry-test", &retrieved) {
		t.Error("Expected cache entry to be expired")
	}
}

func TestCacheMissing(t *testing.T) {
	cacheDir := "/tmp/test-cache-missing-" + time.Now().Format("20060102150405")
	defer os.RemoveAll(cacheDir)

	cache, err := NewCache(cacheDir, time.Hour)
	if err != nil {
		t.Fatalf("Failed to create cache: %v", err)
	}

	var data string
	found := cache.Get("non-existent-key", &data)

	if found {
		t.Error("Expected cache miss for non-existent key")
	}
}
