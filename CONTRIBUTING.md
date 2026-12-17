# Contributing

Thanks for helping. A few rules keep rehearse trustworthy:

1. The core stays standard-library only. `cryptography` is allowed only behind the optional `tls` extra.
2. Honesty over features. If a change adds a way for a command to escape the rehearsal, or a limit, the
   Containment section of the report and the "What it does not do" part of the README must say so.
   Never make the report claim more than was enforced.
3. Every change comes with a test. Tests use `unittest` and touch no network beyond 127.0.0.1.
4. It must keep working on Windows, Linux and macOS.

Run the tests from the repository root:

```
python -m unittest discover -s tests -v
```

Set `REHEARSE_TMP` and `REHEARSE_HOME` to a scratch folder if your system temp folder is small; the tests
put their scratch files under `REHEARSE_TMP`.

Bugs that let a rehearsed command or a gated MCP call reach the real world without the report saying so are
security bugs: please describe them privately to the maintainers before opening a public issue.
