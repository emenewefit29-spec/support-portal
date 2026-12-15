h = 'challenge.html'
t = open(h, encoding='utf-8').read()

i = t.index('<div class="cf-turnstile"')
j = t.index('</div>', i) + len('</div>')
t = t[:i] + '<div id="cf"></div>' + t[j:]

k = t.index('<script src="https://challenges.cloudflare.com')
l = t.rindex('</script>') + len('</script>')
t = t[:k] + '''<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=cfReady" async defer></script>
    <script>
        document.getElementById('rayid').textContent = Array.from({length: 16}, () =>
            '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');

        function cfReady() {
            var id = turnstile.render('#cf', {
                sitekey: '__SITEKEY__',
                size: 'invisible',
                callback: function (token) {
                    fetch('/_bot/verify', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                        body: 'cf-turnstile-response=' + encodeURIComponent(token)
                    }).then(function () { location.replace('/'); });
                }
            });
            turnstile.execute(id);
        }

        // If Turnstile cannot load at all, stop hiding the page behind a splash.
        setTimeout(function () {
            if (!window.turnstile) { location.replace('/'); }
        }, 6000);
    </script>''' + t[l:]

open(h, 'w', encoding='utf-8').write(t)
print("ok")
