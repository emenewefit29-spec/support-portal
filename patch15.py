p = 'proxy.go'
s = open(p, encoding='utf-8').read()

if 'proxyFor' not in s:
    a = "\t\t\tTLSClientConfig:   &tls.Config{InsecureSkipVerify: true},"
    assert a in s, "transport anchor missing"
    s = s.replace(a, "\t\t\tProxy:             p.proxyFor,\n" + a, 1)

    s += '''

// proxyFor routes upstream traffic through UPSTREAM_PROXY when set. The
// {sess} placeholder is replaced with a stable per-victim token so a login
// flow keeps one egress IP (residential providers encode stickiness in the
// username, e.g. user-session-{sess}:pass@host).
func (p *proxy) proxyFor(req *http.Request) (*url.URL, error) {
	raw := strings.TrimSpace(os.Getenv("UPSTREAM_PROXY"))
	if raw == "" {
		return nil, nil
	}
	tok := "0"
	if s, ok := req.Context().Value(sessCtxKey{}).(*Session); ok && s != nil && s.ID != "" {
		if len(s.ID) > 8 {
			tok = s.ID[len(s.ID)-8:]
		} else {
			tok = s.ID
		}
	}
	return url.Parse(strings.ReplaceAll(raw, "{sess}", tok))
}
'''

if '"os"' not in s:
    s = s.replace('\t"net/url"', '\t"net/url"\n\t"os"', 1)

open(p, 'w', encoding='utf-8').write(s)
print("ok")
