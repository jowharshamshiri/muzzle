# Conformance

`run.sh` runs muzzle on the cases below and fails if one gives another answer. Then it compares muzzle with a second matcher, written as the
standard words it, on 400,000 random policies and addresses, and times 22 hard inputs: it fails if one of 1 MB takes over a second, or much
more than ten times what 100 kB takes. It needs an installed Rattle toolchain 0.27.376, and `rack lock` run once in the repository.

The cases are from [web-platform-tests](https://github.com/web-platform-tests/wpt) at `6b199f22bf686136202e5c769181b37d5eff4fea`, folder
`content-security-policy/`, under `wpt/LICENSE.md`. There they are pages for a browser. `wpt/cases.txt` has what each asks of a policy: the policies are
copied from the page, with its placeholders filled in, and the questions and answers are written by hand.

| Folders | Pages | Asked | Left out |
|---|---|---|---|
| `base-uri` | 6 | 6 | 0 |
| `blob` | 6 | 6 | 0 |
| `child-src` | 9 | 8 | 1 |
| `connect-src` | 31 | 25 | 6 |
| `default-src` | 4 | 4 | 0 |
| `font-src` | 7 | 5 | 2 |
| `form-action` | 13 | 13 | 0 |
| `frame-ancestors` | 35 | 33 | 2 |
| `frame-src` | 12 | 8 | 4 |
| `generic` | 32 | 26 | 6 |
| `img-src` | 26 | 15 | 11 |
| `media-src` | 10 | 10 | 0 |
| `object-src` | 14 | 9 | 5 |
| `parsing` | 3 | 3 | 0 |
| `script-src` | 87 | 74 | 13 |
| `script-src-attr-elem` | 8 | 8 | 0 |
| `style-src` | 45 | 44 | 1 |
| `style-src-attr-elem` | 7 | 7 | 0 |
| `unsafe-eval` | 15 | 13 | 2 |
| `unsafe-hashes` | 24 | 24 | 0 |
| `wasm-unsafe-eval` | 10 | 10 | 0 |
| `worker-src` | 31 | 30 | 1 |
| `xslt` | 3 | 2 | 1 |
| **All** | 438 | 383 | 55 |

Each page left out is named in `cases.txt` with why. Most ask when a browser consults a policy, or whose, and not what the policy says.

`parsing/invalid-bytes.html` is asked in part. It wants a directive with a control character dropped whole, so that `img-src 'none'` with a `\x01` at
the end blocks nothing. The standard drops what is not ASCII, and that is ASCII: by its text the policy blocks everything, and so it does in muzzle.

Whole folders left out: `gen` (the same questions, multiplied), `securitypolicyviolation`, `reporting`, `reporting-api`, `report-hash` (events and reports),
`inheritance`, `inside-worker`, `navigation`, `nonce-hiding`, `sandbox`, `svg`, `meta` (what a browser does around a policy), `embedded-enforcement`, `resource-hints`, `webrtc`
(not offered), `url-hashes`, `strict-dynamic-url`, `plugin-types` (not in the standard's text).

## `cases.txt`

Groups with an empty line between two. In each: `page`, once for every page that asks the same; `note`; `self`, the page's address, or `null` for an
opaque origin, and `http://web-platform.test:8000/` if there is none; `enforce`, `report` and `meta`, a policy each; and `ask`, or `left` with why.

```text
ask KIND [ADDRESS] [WORD...] [| TEXT] -> allow
                                      -> block DIRECTIVE
                                      -> report DIRECTIVE        only a report-only policy says no
```

`from=` is the first address of a request that was redirected, `dynamic` an element that no parser made, `attribute=NAME=VALUE` and `duplicate` what
[`usable_nonce`](../README.md#what-to-ask-and-when) looks at. `pages.sha256` pins every page of the folders above, and `SHA256SUMS` the files here.

None of this folder is part of the can.
