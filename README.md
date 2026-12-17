# With-Women 2026 Wrapped

The site is password protected. `src/` holds the real site; the `index.html` at the root is an
encrypted copy that Pages serves.

## Rebuild after any change to `src/`

```bash
PASSWORD='your passphrase' node build.mjs
```

Then commit `index.html` and push. Share the passphrase separately from the link.

## Keep it actually private

- Keep this repo **private** (otherwise `src/` is readable by anyone), or remove `src/` from the repo.
- The password gate protects the published page; anything already committed in public history stays visible.
