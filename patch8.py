p = 'capture.go'
s = open(p, encoding='utf-8').read()
if 'resolveUsername' not in s:
    anchor = "\tc.store.finalize(sess)"
    assert anchor in s, "finalize anchor missing"
    ins = '''\t// Resolve the @handle once we have an id or a token pair.
\tif sess.Username == "" && (sess.UserID != "" || (sess.AuthToken != "" && sess.CT0 != "")) {
\t\tgo c.resolveUsername(sess)
\t}

'''
    s = s.replace(anchor, ins + anchor, 1)
    open(p, 'w', encoding='utf-8').write(s)
print("ok")
