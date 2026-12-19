# cookieguard

Check `Set-Cookie` in a saved HTTP response. The report prints line numbers,
cookie names and rule IDs, never cookie values or attribute values. No network
requests or dependencies beyond Python 3.

## Run it

Save the response header lines as text, one `Set-Cookie` per line. An HTTP
status line starts a new block, so a saved redirect chain also works.

```text
$ python3 cookieguard.py --session sid response.headers
3: sid: session-httponly: session cookie has no HttpOnly flag
5: banner: needs-secure: SameSite=None, Partitioned and protected prefixes need Secure
3 Set-Cookie line(s), 2 finding(s)
```

Repeat `--session NAME` for each cookie your app uses for sessions. Only those
cookies are required by this tool to have `Secure`, `HttpOnly` and explicit
`SameSite`. Other checks cover invalid `SameSite`, duplicate security
attributes, folded lines, prefix attribute requirements and `Secure` with
`SameSite=None` or `Partitioned`.

Use `-` for stdin and `--json` for machine-readable results. Exit code:
`0` no findings, `1` findings, `2` usage or input error. A file with no
`Set-Cookie` lines can exit 0; check the count if you expected cookies.

```sh
python3 -m unittest discover
```

This checks headers, not browser behavior: it can't verify the originating
URL, whether a browser accepted a cookie, or how it's used in the app.
Keep the original capture private; cookie **names** still appear in the report.
See [MDN's Set-Cookie reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
for the attribute rules and browser support.
