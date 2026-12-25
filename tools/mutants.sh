#!/bin/bash
# Copyright 2026 The muzzle contributors
# SPDX-License-Identifier: Apache-2.0

# Shows that muzzle's tests find defects: breaks one thing in each of many copies of the can, and checks that the test named for it
# fails. The copies are packages of one build, which runs JOBS actions at a time (default 4).
#
#   tools/mutants.sh WORK [NAME...]
#
# WORK, which must not exist, gets the copies and the logs. NAMEs run only those mutants. The tests run with proofs off, since the
# contracts say nothing of results and the proofs would accept these defects.

set -euo pipefail
# Bytes and not characters: bash finds text in a large file many times faster so.
export LC_ALL=C
root=$(dirname "$(dirname "$(realpath "$0")")")
[ $# -ge 1 ] || { echo "usage: $0 WORK [NAME...]" >&2; exit 2; }
[ ! -e "$1" ] || { echo "error: $1 exists" >&2; exit 1; }
mkdir -p "$1"
work=$(realpath "$1")
shift
only=" $* "
names=()
tests=()

# copy NAME: a package with the can's code, whose proofs are off.
copy() {
  mkdir "$work/$1"
  cp -r "$root/src" "$root/specs" "$root/proofs" "$work/$1/"
  sed -E 's/^(rattle_library|rattle_test)\($/&\n    proved = False,/' "$root/BUILD.bazel" > "$work/$1/BUILD.bazel"
}

# mutant NAME TEST FILE OLD NEW: OLD must be in FILE exactly once.
mutant() {
  local name=$1 test=$2 file=$3 old=$4 new=$5 source none
  source=$(cat "$root/src/$file"; echo .)
  source=${source%.}
  none=${source//"$old"/}
  [ "$none" != "$source" ] || { echo "error: $name: $file has no such text" >&2; exit 1; }
  [ ${#none} = $((${#source} - ${#old})) ] || { echo "error: $name: $file has that text more than once" >&2; exit 1; }
  grep -F "fn $test()" "$root/src/tests.rt" > /dev/null || { echo "error: $name: there is no test $test" >&2; exit 1; }
  [ "$only" = "  " ] || [[ $only == *" $name "* ]] || return 0
  names+=("$name")
  tests+=("$test")
  copy "$name"
  printf '%s' "${source/"$old"/"$new"}" > "$work/$name/src/$file"
}

sed -E '/^local_path_override\($/,/^\)$/d' "$root/MODULE.bazel" > "$work/MODULE.bazel"
copy unbroken

# Reading.
mutant lowercase-names a_policy_is_read_into_directives policy.rt "let name = name.to_ascii_lowercase();" "let name = name.to_owned();"
mutant ascii-only a_directive_that_is_not_ascii_is_dropped policy.rt "if !part.is_ascii() {" "if false {"
mutant duplicates the_first_of_two_directives_counts policy.rt "if last != Some(name.as_str()) {" "if true {"
mutant last-duplicate the_first_of_two_directives_counts policy.rt "names.push((name, parts.len()));" "names.push((name, usize::MAX - parts.len()));"
mutant by-name the_first_of_two_directives_counts policy.rt "        names.sort_unstable();" ""
mutant meta-drops a_header_has_policies_between_commas_and_a_meta_element_has_one policy.rt "if is_from_header || !is_for_headers(&name) {" "if true {"
mutant header-drops a_frame_needs_all_its_ancestors_allowed policy.rt "if is_from_header || !is_for_headers(&name) {" "if !is_for_headers(&name) {"
mutant meta-report-uri a_header_has_policies_between_commas_and_a_meta_element_has_one policy.rt "name == \"report-uri\" || name" "name"
mutant meta-commas a_header_has_policies_between_commas_and_a_meta_element_has_one csp.rt "self.add(Policy::read(content.as_bytes(), Disposition::Enforce, false));" "for one in content.as_bytes().split(|&byte| byte == b',') { self.add(Policy::read(one, Disposition::Enforce, false)); }"
mutant empty-policies a_header_has_policies_between_commas_and_a_meta_element_has_one csp.rt "if !policy.is_empty() {" "if true {"
mutant header-list a_header_has_policies_between_commas_and_a_meta_element_has_one csp.rt "value.split(|&byte| byte == b',')" "value.split(|&byte| byte == b'|')"
mutant enforces-any an_enforced_directive_is_found_by_name csp.rt "if policy.disposition() == Disposition::Enforce && policy.directive(directive).is_some() {" "if policy.directive(directive).is_some() {"
mutant asked-name an_enforced_directive_is_found_by_name policy.rt "self.entry(&name.to_ascii_lowercase(), &mut Steps::new())?" "self.entry(name, &mut Steps::new())?"
mutant checked what_nobody_checks_and_what_means_nothing_is_told policy.rt "\"base-uri\", \"child-src\"" "\"sandbox\", \"child-src\""
mutant none-beside-others what_nobody_checks_and_what_means_nothing_is_told policy.rt "Source::Nothing => words.len() > 1," "Source::Nothing => false,"
mutant ancestors-list what_nobody_checks_and_what_means_nothing_is_told policy.rt "_ => is_for_ancestors," "_ => false,"
mutant ignored-unchecked what_nobody_checks_and_what_means_nothing_is_told policy.rt "        if !self.is_checked() {" "        if false {"

# Source expressions.
mutant star-word a_star_matches_http_and_the_scheme_of_the_page source.rt "if word == b\"*\" {" "if word.starts_with(b\"*\") && word.ends_with(b\"*\") {"
mutant scheme-letter what_nobody_checks_and_what_means_nothing_is_told source.rt "    if !first.is_ascii_alphabetic() {
        return false;
    }" ""
mutant host-dots hosts_match_whole_or_by_their_end source.rt "    let labels = labels.strip_suffix(b\".\").unwrap_or(labels);
    let mut in_label = false;" "    let labels = labels.strip_suffix(b\"..\").unwrap_or(labels);
    let labels = labels.strip_suffix(b\".\").unwrap_or(labels);
    let mut in_label = false;"
mutant host-one-dot hosts_match_whole_or_by_their_end source.rt "    let labels = labels.strip_suffix(b\".\").unwrap_or(labels);" ""
mutant host-empty-label hosts_match_whole_or_by_their_end source.rt "            if !in_label {
                return false;
            }
            in_label = false;" "            in_label = false;"
mutant host-letters what_nobody_checks_and_what_means_nothing_is_told source.rt "|| byte == b'-' {" "|| byte == b'-' || byte == b'_' {"
mutant host-scheme what_nobody_checks_and_what_means_nothing_is_told source.rt "            if !is_scheme(before) {
                return None;
            }" ""
mutant port-digits what_nobody_checks_and_what_means_nothing_is_told source.rt "if port != b\"*\" && !is_digits(port) {" "if false {"
mutant path-query what_nobody_checks_and_what_means_nothing_is_told source.rt "b'/' | b'-' | b'.'" "b'?' | b'/' | b'-' | b'.'"
mutant path-two-slashes paths_match_by_pieces source.rt "if text.starts_with(b\"//\") {" "if false {"
mutant path-first-digit paths_match_by_pieces source.rt "high.is_ascii_hexdigit() && low.is_ascii_hexdigit()" "low.is_ascii_hexdigit()"
mutant path-second-digit paths_match_by_pieces source.rt " && low.is_ascii_hexdigit()" ""
mutant path-short-percent paths_match_by_pieces source.rt "        _ => false,
    }
}" "        _ => text.starts_with(b\"%\"),
    }
}"
mutant base64-letters a_nonce_allows_scripts_and_styles_from_anywhere source.rt "if padding == 0 && (byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_'))" "if padding == 0"
mutant base64-padding a_nonce_allows_scripts_and_styles_from_anywhere source.rt "if !has_digit || padding >= 2 {" "if padding >= 200 {"
mutant base64-end a_nonce_allows_scripts_and_styles_from_anywhere source.rt "if padding == 0 && (" "if (true) && ("
mutant quote-end self_is_the_page_s_origin_and_safer_ways_to_it source.rt "if word.eq_ignore_ascii_case(b\"'self'\") {" "if word.len() >= 6 && word[..6].eq_ignore_ascii_case(b\"'self'\") {"
mutant keyword-case unsafe_inline_counts_unless_something_stricter_is_there source.rt "word.eq_ignore_ascii_case(b\"'unsafe-inline'\")" "word == b\"'unsafe-inline'\""
mutant nonce-case a_nonce_allows_scripts_and_styles_from_anywhere source.rt "if head.eq_ignore_ascii_case(prefix) {" "if head == prefix {"

# Addresses.
mutant scheme-http schemes_match_themselves_and_safer_ones matching.rt "return is(b\"https\");" "return is(b\"https\") || is(b\"wss\");"
mutant scheme-ws schemes_match_themselves_and_safer_ones matching.rt "is(b\"wss\") || is(b\"http\") || is(b\"https\")" "is(b\"wss\") || is(b\"https\")"
mutant scheme-wss schemes_match_themselves_and_safer_ones matching.rt "source.eq_ignore_ascii_case(b\"wss\") && is(b\"https\")" "false"
mutant star-http a_star_matches_http_and_the_scheme_of_the_page matching.rt "is_any: is_http || is_own_scheme," "is_any: true,"
mutant star-own a_star_matches_http_and_the_scheme_of_the_page matching.rt "is_any: is_http || is_own_scheme," "is_any: is_http,"
mutant self-blob self_is_the_page_s_origin_and_safer_ways_to_it matching.rt "if scheme == \"blob\" {" "if false {"
mutant self-safe self_is_the_page_s_origin_and_safer_ways_to_it matching.rt "|| (ours.scheme() == \"http\" && (" "|| (true && ("
mutant self-port self_is_the_page_s_origin_and_safer_ways_to_it matching.rt "&& url.port() == ours.port()" ""
mutant self-host self_is_the_page_s_origin_and_safer_ways_to_it matching.rt "&& url.host() == Some(ours.host())" ""
mutant own-scheme hosts_match_whole_or_by_their_end matching.rt "            self.fits_own_scheme
        };" "            true
        };"
mutant host-address hosts_match_whole_or_by_their_end matching.rt "let Some(Host::Domain(domain)) = self.url.host() else { return false };" "let Some(host) = self.url.host() else { return false };
        let domain = host.to_string();"
mutant host-place hosts_match_whole_or_by_their_end policy.rt "scheme.len().saturating_add(3)" "scheme.len().saturating_add(2)"
mutant scheme-colon schemes_match_themselves_and_safer_ones matching.rt "word.span.end.saturating_sub(1)" "word.span.end"
mutant host-dot hosts_match_whole_or_by_their_end matching.rt "source.get(1..)" "source.get(2..)"
mutant host-case hosts_match_whole_or_by_their_end matching.rt "    source.eq_ignore_ascii_case(domain)
" "    source == domain
"
mutant host-end-case hosts_match_whole_or_by_their_end matching.rt "end.eq_ignore_ascii_case(ending)" "end == ending"
mutant port-none ports_match_by_number matching.rt "return url.port().is_none()" "return true"
mutant port-wraps ports_match_by_number matching.rt "port.map(|port| port as u32) == Some(number)" "port.map(|port| port as u32) == Some(number % 65536)"
mutant port-default ports_match_by_number matching.rt "None => default_port(url.scheme())," "None => None,"
mutant port-star ports_match_by_number matching.rt "if digits == b\"*\" {" "if false {"
mutant path-exact paths_match_by_pieces matching.rt "source.ends_with(b\"/\") || other == path.len()" "true"
mutant path-prefix paths_match_by_pieces matching.rt "source.ends_with(b\"/\") || other == path.len()" "other == path.len()"
mutant path-separator paths_match_by_pieces matching.rt "return (Unit::Separator, 1);" "return (Unit::Byte(b'/'), 1);"
mutant path-decode paths_match_by_pieces matching.rt "if byte == b'%' && text.len() - at > 2 {" "if false && text.len() - at > 2 {"
mutant path-end paths_match_by_pieces matching.rt "        if other >= path.len() {
            return false;
        }" "        if other >= path.len() {
            return true;
        }"
mutant path-root paths_match_by_pieces matching.rt "(source == b\"/\" && path.len() == 0)" "false"
mutant redirect-path after_a_redirect_paths_do_not_count_and_the_first_address_is_told matching.rt "has_path: !is_redirected," "has_path: true,"

# Requests.
mutant reported-address after_a_redirect_paths_do_not_count_and_the_first_address_is_told request.rt "report_url(self.first)" "report_url(self.url)"
mutant response-address after_a_redirect_paths_do_not_count_and_the_first_address_is_told csp.rt "self.ask_address(request, response, None" "self.ask_address(request, request.url, None"
mutant report-scheme an_address_is_told_without_its_secrets request.rt "if url.scheme() != \"http\" && url.scheme() != \"https\" {" "if false {"
mutant report-fragment an_address_is_told_without_its_secrets request.rt "    shown.without_fragment()" "    shown.to_string()"
mutant report-password an_address_is_told_without_its_secrets request.rt "|| shown.set_password(\"\").is_err()" ""
mutant report-username an_address_is_told_without_its_secrets request.rt "shown.set_username(\"\").is_err() || " ""
mutant worker-child each_destination_has_its_directive csp.rt "&[\"worker-src\", \"child-src\", \"script-src\", \"default-src\"]" "&[\"worker-src\", \"script-src\", \"default-src\"]"
mutant frame-child each_destination_has_its_directive csp.rt "&[\"frame-src\", \"child-src\", \"default-src\"]" "&[\"frame-src\", \"default-src\"]"
mutant order-elem each_destination_has_its_directive csp.rt "&[\"script-src-elem\", \"script-src\", \"default-src\"]" "&[\"script-src\", \"script-src-elem\", \"default-src\"]"
mutant no-default each_destination_has_its_directive csp.rt "&[\"img-src\", \"default-src\"]" "&[\"img-src\"]"
mutant json each_destination_has_its_directive csp.rt "        Destination::Json | Destination::Text | Destination::WebIdentity | Destination::Other => \"connect-src\",
        Destination::Report => return None," "        Destination::Text | Destination::WebIdentity | Destination::Other => \"connect-src\",
        Destination::Report | Destination::Json => return None,"
mutant xslt strict_dynamic_trusts_what_scripts_insert csp.rt "        Destination::Script | Destination::Xslt |" "        Destination::Xslt => return None,
        Destination::Script |"
mutant nonce-anywhere a_nonce_allows_scripts_and_styles_from_anywhere csp.rt "if rules != Rules::Address && policy.has_nonce" "if policy.has_nonce"
mutant nonce-style a_nonce_allows_scripts_and_styles_from_anywhere csp.rt "if rules != Rules::Address && policy.has_nonce" "if rules == Rules::Script && policy.has_nonce"
mutant rules-default a_nonce_allows_scripts_and_styles_from_anywhere csp.rt "let name = if name == \"default-src\" || name == \"child-src\" { effective } else { name };" ""
mutant empty-nonce what_nobody_checks_and_what_means_nothing_is_told source.rt "    has_digit
}" "    true
}"
mutant integrity-any integrity_allows_a_script_if_all_its_hashes_are_listed csp.rt "        if !policy.has_hash(entry, hash.algorithm(), hash.value(), true, steps) {
            return false;
        }" "        if policy.has_hash(entry, hash.algorithm(), hash.value(), true, steps) {
            return true;
        }"
mutant integrity-none integrity_allows_a_script_if_all_its_hashes_are_listed csp.rt "    hashes.len() > 0" "    true"
mutant integrity-loose integrity_allows_a_script_if_all_its_hashes_are_listed csp.rt "hash.value(), true, steps)" "hash.value(), false, steps)"
mutant integrity-style integrity_allows_a_script_if_all_its_hashes_are_listed csp.rt "            if rules == Rules::Script {" "            if rules != Rules::Address {"
mutant dynamic-parser strict_dynamic_trusts_what_scripts_insert csp.rt "                    if request.is_parser_inserted {" "                    if false {"
mutant dynamic-hosts strict_dynamic_trusts_what_scripts_insert csp.rt "                if entry.facts.strict_dynamic {" "                if entry.facts.strict_dynamic && !request.is_parser_inserted {"
mutant report-blocks report_only_policies_tell_and_do_not_block csp.rt "        if disposition == Disposition::Enforce {
            self.is_blocked = true;
        }" "        self.is_blocked = true;"
mutant report-asked report_only_policies_tell_and_do_not_block csp.rt "Some(Disposition::Report), &mut Steps" "None, &mut Steps"
mutant enforce-asked report_only_policies_tell_and_do_not_block csp.rt "Some(Disposition::Enforce), &mut Steps" "None, &mut Steps"
mutant places report_only_policies_tell_and_do_not_block csp.rt "Violation { policy: place," "Violation { policy: self.violations.len(),"

# Inline.
mutant inline-nonce unsafe_inline_counts_unless_something_stricter_is_there csp.rt "entry.has_nonce() || entry.has_hash()" "entry.has_hash()"
mutant inline-hash unsafe_inline_counts_unless_something_stricter_is_there csp.rt "entry.has_nonce() || entry.has_hash()" "entry.has_nonce()"
mutant inline-dynamic unsafe_inline_counts_unless_something_stricter_is_there csp.rt "|| (what.is_script() && facts.strict_dynamic)" ""
mutant inline-dynamic-style unsafe_inline_counts_unless_something_stricter_is_there csp.rt "(what.is_script() && facts.strict_dynamic)" "facts.strict_dynamic"
mutant inline-directive each_inline_thing_has_its_directive csp.rt "Inline::ScriptAttribute => \"script-src-attr\"" "Inline::ScriptAttribute => \"script-src-elem\""
mutant inline-style-directive each_inline_thing_has_its_directive csp.rt "Inline::StyleAttribute => \"style-src-attr\"" "Inline::StyleAttribute => \"style-src-elem\""
mutant inline-dynamic-parser nonces_and_strict_dynamic_count_for_elements csp.rt "(facts.strict_dynamic && !parser_inserted)" "facts.strict_dynamic"
mutant unsafe-hashes hashes_are_of_the_text csp.rt "_ => facts.unsafe_hashes && digests" "_ => digests"
mutant hash-url-safe hashes_are_of_the_text policy.rt "        b'-' => b'+'," ""
mutant hash-order hashes_are_of_the_text policy.rt "rank(a_algorithm).cmp(&rank(b_algorithm)).then(compare_digits(a, b)).then(a.cmp(b))" "rank(a_algorithm).cmp(&rank(b_algorithm)).then(a.cmp(b)).then(compare_digits(a, b))"
mutant hash-384 hashes_are_of_the_text csp.rt "(facts.sha384 && is_listed(&mut self.sha384, Algorithm::Sha384" "(facts.sha384 && is_listed(&mut self.sha384, Algorithm::Sha256"
mutant hash-512 hashes_are_of_the_text policy.rt "Algorithm::Sha512 => facts.sha512 = true" "Algorithm::Sha512 => {}"
mutant markup-name a_nonce_does_not_count_where_markup_was_left_open inline.rt "holds_markup(name.as_bytes()) || " ""
mutant markup-value a_nonce_does_not_count_where_markup_was_left_open inline.rt " || holds_markup(value.as_bytes())" ""
mutant markup-case a_nonce_does_not_count_where_markup_was_left_open inline.rt "head.eq_ignore_ascii_case(word)" "head == word"
mutant markup-link a_nonce_does_not_count_where_markup_was_left_open inline.rt " || begins_with(rest, b\"link\")" ""
mutant duplicate-attribute a_nonce_does_not_count_where_markup_was_left_open inline.rt "    if had_duplicate {" "    if false {"
mutant sample-length a_sample_is_given_where_the_deciding_directive_asks inline.rt "if units > SAMPLE {" "if units > SAMPLE + 1 {"
mutant sample-units a_sample_is_given_where_the_deciding_directive_asks inline.rt "c.len_utf16()" "c.len_utf8()"
mutant sample-always a_sample_is_given_where_the_deciding_directive_asks csp.rt "if entry.facts.report_sample { sample(source) }" "if true { sample(source) }"

# Code, base, forms, frames.
mutant eval-keyword compiling_asks_script_src_or_default_src csp.rt "            if !entry.facts.unsafe_eval {" "            if !entry.facts.unsafe_eval && !entry.facts.wasm_unsafe_eval {"
mutant wasm-keyword compiling_asks_script_src_or_default_src csp.rt "if !entry.facts.unsafe_eval && !entry.facts.wasm_unsafe_eval {" "if !entry.facts.unsafe_eval {"
mutant wasm-eval compiling_asks_script_src_or_default_src csp.rt "if !entry.facts.unsafe_eval && !entry.facts.wasm_unsafe_eval {" "if !entry.facts.wasm_unsafe_eval {"
mutant base-stops a_base_is_asked_up_to_the_first_policy_that_blocks csp.rt "                    if verdict.is_blocked {
                        return verdict;
                    }" ""
mutant base-stops-early a_base_is_asked_up_to_the_first_policy_that_blocks csp.rt "                    if verdict.is_blocked {
                        return verdict;" "                    if true {
                        return verdict;"
mutant form-redirect a_form_goes_where_form_action_says csp.rt "Target::new(request.url, self.self_origin.as_ref(), request.is_redirected, steps)" "Target::new(request.url, self.self_origin.as_ref(), false, steps)"
mutant ancestors-any a_frame_needs_all_its_ancestors_allowed csp.rt "for target in targets.iter() {" "for target in targets.iter().take(1) {"
mutant ancestors-opaque a_frame_needs_all_its_ancestors_allowed csp.rt "                    None => false,
                };
                if !is_match {" "                    None => true,
                };
                if !is_match {"
mutant ancestors-limit a_frame_needs_all_its_ancestors_allowed csp.rt "if ancestors.len() > MAX_ANCESTORS {" "if ancestors.len() >= MAX_ANCESTORS {"

# How much is looked at.
mutant steps-sorted nonces_and_hashes_are_searched_and_not_read_through policy.rt "Ordering::Less => low = middle + 1,
                Ordering::Greater => high = middle,
            }
        }
        false
    }

    /// Whether the directive has the hash" "Ordering::Less => low = low + 1,
                Ordering::Greater => high = high - 1,
            }
        }
        false
    }

    /// Whether the directive has the hash"
mutant steps-hash-again a_text_is_hashed_once_for_an_algorithm csp.rt "    if hash.is_none() {" "    if true {"
mutant steps-hash-always a_page_without_policies_costs_nothing csp.rt "(facts.sha256 && is_listed(" "(is_listed("
mutant integrity-repeated integrity_is_not_read_again_for_each_policy csp.rt "        if is_new {" "        if true {"
mutant steps-self a_question_looks_at_each_source_once csp.rt "            if target.is_none() {
                target = Some(Target::new(url," "            for _ in policy.words(entry) {
                target = Some(Target::new(url,"

status=0
(cd "$work" && "$root/tools/bazel.sh" test --keep_going --jobs="${JOBS:-4}" --test_output=errors //...) > "$work/build.log" 2>&1 || status=$?
(cd "$work" && "$root/tools/bazel.sh" shutdown)

# fails NAME TEST: whether the test failed on that copy.
fails() {
  grep -E "^FAILED +muzzle::tests::$2(:|$)" "$work/bazel-testlogs/$1/muzzle_test/test.log" > /dev/null
}

# Without a defect every test has to pass, or a failure would say nothing. Bazel's status is 3 when only tests fail.
[ "$status" = 0 ] || [ "$status" = 3 ] || { echo "error: the build ended with $status and not with failed tests: see $work/build.log" >&2; exit 1; }
grep -E '^//unbroken:muzzle_test .*PASSED' "$work/build.log" > /dev/null ||
  { echo "error: the tests do not pass on the code as it is: see $work/build.log" >&2; exit 1; }

missed=0
for i in "${!names[@]}"; do
  if fails "${names[i]}" "${tests[i]}"; then
    echo "found   ${names[i]}: ${tests[i]} fails"
  else
    echo "MISSED  ${names[i]}: ${tests[i]} does not fail"
    missed=1
  fi
done
[ $missed = 0 ] || exit 1
echo "every defect was found: ${#names[@]}"
