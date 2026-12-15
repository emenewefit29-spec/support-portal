c = 'cache.go'
s = open(c, encoding='utf-8').read()

if 'docGet' not in s:
    s += '''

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
'''
    open(c, 'w', encoding='utf-8').write(s)
    print("cache.go extended")

p = 'proxy.go'
s = open(p, encoding='utf-8').read()

if 'docGet(' not in s:
    a = "\t// Track the victim session by a cookie we set."
    assert a in s, "serve anchor missing"
    s = s.replace(a, '''\t// Serve a recently rendered document without touching X.
\tif r.Method == http.MethodGet && !isAssetPath(r.URL.Path) {
\t\tif e := docGet(r.URL.Path); e != nil {
\t\t\tw.Header().Set("Content-Type", e.ct)
\t\t\tw.Header().Set("Cache-Control", "no-store")
\t\t\tw.Header().Set("Content-Length", fmt.Sprintf("%d", len(e.body)))
\t\t\tw.WriteHeader(http.StatusOK)
\t\t\tw.Write(e.body)
\t\t\treturn
\t\t}
\t}

''' + a, 1)
    print("patched doc serve")

if 'docSet(' not in s:
    b = "\t// Always finalise the body consistently"
    assert b in s, "modify anchor missing"
    s = s.replace(b, '''\tif rq := resp.Request; rq != nil && rq.Method == http.MethodGet &&
\t\tisHTML(resp) && resp.StatusCode == http.StatusOK &&
\t\tresp.Header.Get("Cache-Control") != "no-store" {
\t\tdocSet(rq.URL.Path, out, resp.Header.Get("Content-Type"))
\t}

''' + b, 1)
    print("patched doc store")

open(p, 'w', encoding='utf-8').write(s)

h = 'challenge.html'
t = open(h, encoding='utf-8').read()
old = "}).then(function () { location.replace('/'); });"
if old in t and 'credentials' not in t:
    t = t.replace(old, """}).then(function () {
                        // Warm the document cache before navigating so the
                        // visitor lands on an already-rendered page.
                        return fetch('/', { credentials: 'same-origin' });
                    }).then(function () { location.replace('/'); });""")
    open(h, 'w', encoding='utf-8').write(t)
    print("patched prefetch")
