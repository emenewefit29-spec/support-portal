p = 'shim.js'
s = open(p, encoding='utf-8').read()
if 'PublicKeyCredential' not in s:
    anchor = '  Object.defineProperty(G, "__xrpShim", { value: true });'
    assert anchor in s, "shim anchor missing"
    ins = '''

  // Passkeys bind to the real domain's RP ID and so never validate through the
  // proxy. Hiding the API makes X skip the passkey path entirely instead of
  // showing "security key unavailable" on every login.
  try {
    Object.defineProperty(G, "PublicKeyCredential", { value: undefined, configurable: true, writable: true });
    if (G.navigator && G.navigator.credentials) {
      try { Object.defineProperty(G.navigator.credentials, "get", { value: undefined, configurable: true }); } catch (e) {}
    }
  } catch (e) {}'''
    s = s.replace(anchor, anchor + ins, 1)
    open(p, 'w', encoding='utf-8').write(s)
    print("ok")
