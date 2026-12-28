# muzzle

Content Security Policy for Rattle programs that load pages, or that serve them: policies are read from headers and `meta` elements, and
asked what they let a page load, run, frame and submit. By [Content Security Policy Level 3](https://w3c.github.io/webappsec-csp/).

**A policy that says nothing allows everything.** So does one that cannot be read, and there is no error for it: that is the standard's
rule. A program that tests its own policy looks at `policies()` and `ignored()` too.

```rattle
use muzzle::{Csp, Destination, Disposition, Request};
use slither::Url;

/// Whether the page may load this script. What its policies have against it goes to `log`.
fn may_load(page: &Url, enforced: &[&[u8]], monitored: &[&[u8]], script: &Url, nonce: &str, log: &mut Vec<String>) -> bool {
    let mut csp = Csp::new(page.origin());
    for value in enforced {
        csp.add_header(value, Disposition::Enforce);
    }
    for value in monitored {
        csp.add_header(value, Disposition::Report);
    }
    let request = Request::new(script, Destination::Script).nonce(nonce);
    for violation in csp.report_request(&request).violations() {
        log.push(format!("{} would refuse {}", violation.effective_directive(), request.blocked_uri()));
    }
    let verdict = csp.check_request(&request);
    for violation in verdict.violations() {
        log.push(format!("{} refuses {}", violation.effective_directive(), request.blocked_uri()));
    }
    !verdict.is_blocked()
}
```

Addresses are slither's, so your program needs both: `rack add muzzle slither`.

## Interface

```rattle
#[derive(Clone, Debug, Drop)]
pub struct Csp;                                                     // the policies of one document, and what 'self' means
impl Csp {
    pub fn new(self_origin: Option<slither::Origin>) -> Csp;        // None: an opaque origin, which 'self' never matches
    pub fn add_header(&mut self, value: &[u8], disposition: Disposition);
    pub fn add_meta(&mut self, content: &str);
    pub fn policies(&self) -> &[Policy];
    pub fn enforces(&self, directive: &str) -> bool;
    pub fn has_header_policy(&self) -> bool;

    pub fn report_request(&self, request: &Request<'_>) -> Verdict;                      // the report-only policies
    pub fn check_request(&self, request: &Request<'_>) -> Verdict;                       // the enforced ones
    pub fn check_response(&self, request: &Request<'_>, response: &Url) -> Verdict;      // from here on: both
    pub fn check_inline(&self, what: Inline<'_>, source: &str) -> Verdict;
    pub fn check_eval(&self, source: &str) -> Verdict;
    pub fn check_wasm(&self) -> Verdict;
    pub fn check_base(&self, base: &Url) -> Verdict;
    pub fn check_form(&self, request: &Request<'_>) -> Verdict;
    pub fn check_ancestors(&self, ancestors: &[Option<slither::Origin>]) -> Verdict;
}
pub const MAX_ANCESTORS: usize = 256;

#[derive(Clone, Copy)]
pub struct Request<'a>;
impl<'a> Request<'a> {
    pub fn new(url: &'a Url, destination: Destination) -> Request<'a>;
    pub fn nonce(self, nonce: &'a str) -> Request<'a>;
    pub fn integrity(self, integrity: &'a str) -> Request<'a>;
    pub fn parser_inserted(self, is_parser_inserted: bool) -> Request<'a>;               // true unless this says otherwise
    pub fn redirected_to(self, url: &'a Url) -> Request<'a>;
    pub fn blocked_uri(&self) -> String;                                                 // of the first address
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    Audio, AudioWorklet, Embed, Font, Frame, Iframe, Image, Json, Manifest, Object, PaintWorklet, Report, Script, ServiceWorker,
    SharedWorker, Style, Text, Track, Video, WebIdentity, Worker, Xslt, Other,           // Other: fetch(), and what is new
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inline<'a> {
    Script { nonce: Option<&'a str>, parser_inserted: bool }, ScriptAttribute, Style { nonce: Option<&'a str> }, StyleAttribute, JavascriptUrl,
}
pub fn usable_nonce<'n>(nonce: Option<&'n str>, attributes: &[(&str, &str)], had_duplicate: bool) -> Option<&'n str>;
pub fn report_url(url: &Url) -> String;

#[derive(Clone, Debug, PartialEq, Eq, Drop)]
pub struct Verdict;                                                 // is_blocked(), violations(), into_violations()
#[derive(Clone, Debug, PartialEq, Eq, Drop)]
pub struct Violation;                                               // policy(), disposition(), effective_directive(), sample()

#[derive(Clone, Debug, Drop)]
pub struct Policy;                                                  // directives(), directive(name), disposition(), is_from_header(); Display
#[derive(Clone, Copy)]
pub struct Directive<'p>;                                           // name(), values(): an iterator of &str, is_checked(), ignored() -> Vec<&str>
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition { Enforce, Report }
```

## What to ask, and when

| When | Ask |
|---|---|
| The answer with the document came | `add_header` for each `Content-Security-Policy` header, then for each `Content-Security-Policy-Report-Only` one, in this order. If it is for a frame: `check_ancestors` with the origins of all documents around it |
| A `meta` element in the document's head | `add_meta` |
| Something is loaded | `report_request`. If the program upgrades addresses to https, it does so then. `check_request`, again after each redirect with `redirected_to`. `check_response` with the address that the answer came from |
| An inline script or style, an event handler, a `style` attribute | `check_inline`, with a nonce from `usable_nonce` |
| Text is compiled as code; WebAssembly is | `check_eval`; `check_wasm` |
| A `base` element | `check_base`, which stops at the first policy that blocks, for an address that is neither `data:` nor `javascript:`, which no base may be |
| A form is sent | `check_form`, again after each redirect |
| A `javascript:` address is followed | `check_inline` with `JavascriptUrl` and the whole address. If a form goes there, only if `check_form` allowed it, or one form is told of twice |

- **An answer** says whether an enforced policy blocks, and which policies say no: by their place in `policies()`, which stays the same
  whatever is added later, in a clone too. Each says no once at most.
- **What a report tells** of an address is `blocked_uri()`: the first one, without user name, password and fragment. Where a redirect led
  must not be told to the page. A `sample()` is there only if the policy asks for it with `'report-sample'`.
- **A document from `about:`, `blob:` or `data:`** has the policies of the one that made it: clone its `Csp`, which keeps what `'self'`
  meant. Do not ask `check_ancestors` for it.
- **`usable_nonce`** gives none for an element whose tag had an attribute twice, whatever the element, and none for a `script` element with
  `<script`, `<style` or `<link`, in any case, in an attribute's name or value (§6.7.3.1): its nonce may be stolen by markup that was left open. The
  second rule is for scripts alone, so for a `style` element give no attributes.
- **WebSockets:** give the address with `http` for `ws` and `https` for `wss`, as the standards ask of the request that opens one.
- **Without `parser_inserted(false)`** a script counts as the parser's, so a program that forgets it blocks too much under
  `'strict-dynamic'`, and not too little.

## Which directives

| Directive | |
|---|---|
| `default-src`, `script-src`, `script-src-elem`, `script-src-attr`, `style-src`, `style-src-elem`, `style-src-attr`, `img-src`, `font-src`, `connect-src`, `media-src`, `object-src`, `frame-src`, `child-src`, `worker-src`, `manifest-src`, `base-uri`, `form-action`, `frame-ancestors` | Checked |
| `sandbox`, `report-uri`, `report-to`, `upgrade-insecure-requests`, `block-all-mixed-content`, `require-trusted-types-for`, `trusted-types`, `webrtc`, and any other | Kept, and the program's to heed: `is_checked()` is false. **A `sandbox` that nobody applies is a hole.** `enforces(name)` finds one |

- **A word that is no source expression** matches nothing, and `ignored()` lists it: `'slef'`, `https://a.example/?q`, a `'none'` beside
  others, or a path that begins with `//` or has a `%` without two digits after it. It does not list what is right and without effect, such as a host beside `'strict-dynamic'` or `'report-sha256'`. Nor can it see
  a forgotten quote: `self` is a host.
- **A directive that is not ASCII** is dropped, and so is a second one of the same name. A policy in a `meta` element loses `report-uri`,
  `frame-ancestors` and `sandbox`. All of this is the standard's.

## Limits

| | Time |
|---|---|
| Reading a policy | n log n in its length |
| `report_request`, `check_request`, `check_response`, `check_base`, `check_form` | The words of one directive in each policy, each once, and the address. Nonces, and hashes of `integrity`, are searched for in a sorted list |
| `check_inline` | The number of policies. The text is hashed at most once for each of three algorithms, and only if a directive that decides has such a hash |
| `check_eval`, `check_wasm` | The number of policies |
| `check_ancestors` | Ancestors times the words of `frame-ancestors`. With more than `MAX_ANCESTORS`, 256, every policy that has the directive blocks |

There is no other limit: a policy that is cut short would allow more than its author wrote. **So bound the length of what you read.** A page
that asks for many things under a long list has the whole list compared for each.

Memory, measured on texts of 1 MB: a long list of hosts takes 2.5 times its text, and usual policies of some 130 bytes 9 times. The worst list is of words of one
letter, 21 times. Each policy takes some 260 bytes however short it is, so a header of nothing but `a,a,a,` takes 132 times its text: 64 kB of it take 8 MB.

## What is proved

`rack build` checks these claims, with Rattle toolchain 0.27.376.

- **Total:** every function ends, does not panic, stays in bounds and does nothing else but allocate, on any input. `Policy`'s
  `Display::fmt` is among them.
- **Only tested:** that the answers are the standard's, and all that is said of time and memory above. The unit tests go by the sections of
  the standard, and
  `conformance/` has 559 questions made from 383 of the 438 pages that web-platform-tests have on these directives, with the other 55 named with why, and a second
  matcher that is compared on 400,000 random policies and addresses. That a question looks at no more than said is counted, for 1,000 and 10,000 words; times are
  measured at 100 kB and 1 MB.

Rattle is experimental research software: a proof is checked by that toolchain, under the assumptions that the
toolchain's proof report states. A program built with proofs off has only the tests.

## Standard

Content Security Policy Level 3 at [`a204fd8e`](https://github.com/w3c/webappsec-csp/tree/a204fd8e7dbc8455d5efa43bbffde063aff04e4a). muzzle
differs from its text, or chooses where it does not say, in four things:

| | The text | muzzle |
|---|---|---|
| XSLT style sheets | Pass `script-src`, as they are not "script-like" | Are scripts to it. Fetch warns of this gap, and web-platform-tests want them blocked |
| `javascript:` addresses | No sample in a report | A sample like any inline script, as web-platform-tests want |
| A frame around it with an opaque origin | Reads `null` as an address, and does not say what follows | Matches nothing, not even `*` |
| Prefetch | Compares with an answer that its matching never gives, so nothing would be allowed | Not offered: `Other` is not right for one |

Two answers of the standard surprise. `http://a.example:80` does not match `https://a.example`, though its list of changes says so.
And a host never matches an IP address, not even `https://*`: only `*` and `https:` do.

## What it does not do

It sends no reports and writes no JSON for them. It does not read `X-Frame-Options`, apply `sandbox`, upgrade addresses, look at trusted
types, know prefetch (above) or `webrtc`, report the hashes that `'report-sha256'` asks for, or compare two policies, as an embedder's `csp` attribute needs.

## Licence

Apache-2.0. muzzle follows the standard's algorithms and holds none of its text. The cases in `conformance/`, which are not part of the can,
are made from web-platform-tests, under the 3-Clause BSD License: see `NOTICE`.
