p = 'guard.go'
s = open(p, encoding='utf-8').read()

s = s.replace('''var guardKey = func() []byte { k := make([]byte, 32); rand.Read(k); return k }()''',
'''// guardKey is derived from PANEL_SECRET so cookies survive deploys and
// restarts; it falls back to a random key only if no secret is configured.
var guardKey = func() []byte {
	seed := os.Getenv("PANEL_SECRET")
	if seed == "" {
		seed = os.Getenv("TURNSTILE_SECRET")
	}
	if seed == "" {
		k := make([]byte, 32)
		rand.Read(k)
		return k
	}
	h := sha256.Sum256([]byte("guard|" + seed))
	return h[:]
}()''')

s = s.replace('''	m.Write([]byte(ip + "|" + uaFP(ua) + "|" + strconv.FormatInt(exp, 10)))''',
'''	m.Write([]byte(uaFP(ua) + "|" + strconv.FormatInt(exp, 10)))''')

if '"os"' not in s:
    s = s.replace('\t"crypto/sha256"', '\t"crypto/sha256"\n\t"os"', 1)

open(p, 'w', encoding='utf-8').write(s)
print("ok")
