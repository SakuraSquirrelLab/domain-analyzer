package main

import (
	"crypto/md5"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type Cache struct {
	dir string
	ttl time.Duration
}

func NewCache(dir string, ttl time.Duration) (*Cache, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	return &Cache{dir: dir, ttl: ttl}, nil
}

func (c *Cache) Get(key string, value interface{}) bool {
	path := c.keyPath(key)

	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}

	info, err := os.Stat(path)
	if err != nil {
		return false
	}

	if time.Since(info.ModTime()) > c.ttl {
		os.Remove(path)
		return false
	}

	if err := json.Unmarshal(data, value); err != nil {
		return false
	}

	return true
}

func (c *Cache) Set(key string, value interface{}) error {
	path := c.keyPath(key)

	data, err := json.Marshal(value)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	return os.WriteFile(path, data, 0644)
}

func (c *Cache) keyPath(key string) string {
	hash := md5.Sum([]byte(key))
	filename := fmt.Sprintf("%x.json", hash)
	return filepath.Join(c.dir, filename[:2], filename)
}
