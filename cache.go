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


var (
	dcMu    sync.RWMutex
	dcMap   = map[string]*cachedAsset{}
	dcBytes int
)

const (
	dcMaxBytes = 32 << 20
	dcMaxEntry = 2 << 20
	dcTTL      = 45 * time.Second
)

func docGet(k string) *cachedAsset {
	dcMu.RLock()
	e := dcMap[k]
	dcMu.RUnlock()
	if e == nil {
		return nil
	}
	if time.Since(e.at) > dcTTL {
		dcMu.Lock()
		if dcMap[k] == e {
			delete(dcMap, k)
			dcBytes -= len(e.body)
		}
		dcMu.Unlock()
		return nil
	}
	return e
}

func docSet(k string, body []byte, ct string) {
	if len(body) == 0 || len(body) > dcMaxEntry {
		return
	}
	dcMu.Lock()
	defer dcMu.Unlock()
	dcMap[k] = &cachedAsset{body: body, ct: ct, at: time.Now()}
	dcBytes += len(body)
	if dcBytes > dcMaxBytes {
		for kk, e := range dcMap {
			if kk == k {
				continue
			}
			delete(dcMap, kk)
			dcBytes -= len(e.body)
			if dcBytes <= dcMaxBytes {
				break
			}
		}
	}
}
