p = 'proxy.go'
s = open(p, encoding='utf-8').read()

a_old = '''if r.URL.Path == "/_bot/verify" && r.Method == http.MethodPost {
		http.SetCookie('''
a_new = '''if r.URL.Path == "/_bot/verify" && r.Method == http.MethodPost {
		_ = r.ParseForm()
		if !verifyTurnstile(r.PostFormValue("cf-turnstile-response"), ip) {
			http.Error(w, "challenge failed", http.StatusForbidden)
			return
		}
		http.SetCookie('''
assert a_old in s, "verify anchor missing"
s = s.replace(a_old, a_new)

assert s.count("w.Write(challengeHTML)") == 1, "challenge write anchor missing"
s = s.replace("w.Write(challengeHTML)", "w.Write(renderChallenge())")
open(p, 'w', encoding='utf-8').write(s)

h = 'challenge.html'
t = open(h, encoding='utf-8').read()
i = t.index('<div class="cf-turnstile-wrapper"')
j = t.index('<div class="spacer"></div>')
t = t[:i] + '''<div class="cf-turnstile" data-sitekey="__SITEKEY__" data-theme="dark" data-callback="verify"></div>
        </div>
    </div>

    ''' + t[j:]

k = t.index('<script>')
l = t.index('</script>', k) + len('</script>')
t = t[:k] + '''<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
    <script>
        document.getElementById('rayid').textContent = Array.from({length: 16}, () =>
            '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');

        window.verify = async function (token) {
            await fetch('/_bot/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: 'cf-turnstile-response=' + encodeURIComponent(token)
            });
            location.replace('/');
        };
    </script>''' + t[l:]

t = t.replace('</style>', '.cf-turnstile{margin-bottom:1.5rem}\n    </style>')
open(h, 'w', encoding='utf-8').write(t)
print("ok")
