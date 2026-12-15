h = 'challenge.html'
t = open(h, encoding='utf-8').read()

if 'id="wait"' not in t:
    anchor = '<div id="cf"></div>'
    assert anchor in t, "cf anchor missing"
    t = t.replace(anchor, anchor + '''

            <div id="wait">
                <div class="sp"></div>
                <span>Vérification…</span>
            </div>''', 1)
    print("added indicator")

if '.sp{' not in t:
    css = '''#wait{display:flex;align-items:center;gap:.6rem;color:#a3a3a3;font-size:.875rem;margin-bottom:1.5rem}
        #wait .sp{width:18px;height:18px;border:2px solid #333;border-top-color:#f6821f;border-radius:50%;animation:sp .8s linear infinite}
        @keyframes sp{to{transform:rotate(360deg)}}
        '''
    t = t.replace('</style>', css + '</style>', 1)
    print("added styles")

open(h, 'w', encoding='utf-8').write(t)
