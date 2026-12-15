package main

import (
	"strings"
	"sync"
	"time"
)

type cachedAsset struct {
	body []byte
	ct   string
	at   time.Time
}

var (
	acMu    sync.RWMutex
	acMap   = map[string]*cachedAsset{}
	acBytes int
)

const (
	acMaxBytes = 96 << 20
	acMaxEntry = 3 << 20
	acTTL      = 15 * time.Minute
)

func isAssetPath(p string) bool {
	i := strings.LastIndexByte(p, '.')
	if i < 0 {
		return false
	}
	switch strings.ToLower(p[i:]) {
	case ".js", ".css", ".woff", ".woff2", ".ttf", ".png", ".jpg", ".jpeg",
		".gif", ".webp", ".svg", ".ico", ".mp4":
		return true
	}
	return false
}

func cacheGet(k string) *cachedAsset {
	acMu.RLock()
	e := acMap[k]
	acMu.RUnlock()
	if e == nil {
		return nil
	}
	if time.Since(e.at) > acTTL {
		acMu.Lock()
		if acMap[k] == e {
			delete(acMap, k)
			acBytes -= len(e.body)
		}
		acMu.Unlock()
		return nil
	}
	return e
}

func cacheSet(k string, body []byte, ct string) {
	if len(body) == 0 || len(body) > acMaxEntry {
		return
	}
	acMu.Lock()
	defer acMu.Unlock()
	if _, ok := acMap[k]; ok {
		return
	}
	if acBytes+len(body) > acMaxBytes {
		for kk, e := range acMap {
			delete(acMap, kk)
			acBytes -= len(e.body)
			if acBytes+len(body) <= acMaxBytes {
				break
			}
		}
	}
	acMap[k] = &cachedAsset{body: body, ct: ct, at: time.Now()}
	acBytes += len(body)
}
