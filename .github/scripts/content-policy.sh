#!/usr/bin/env bash
# Content policy for this public repository.
#
# 1. Public text is English: no Cyrillic in tracked files, commit messages,
#    or the pull request title and body.
# 2. Optional extra patterns from the CONTENT_POLICY_REGEX secret (a Perl
#    regular expression, matched case-insensitively). The pattern list lives
#    outside the repository on purpose.
#
# Findings are reported as file:line only; matched text is never printed.
#
# Environment:
#   CONTENT_POLICY_REGEX  optional extra pattern
#   BASE_SHA              optional; commit messages in BASE_SHA..HEAD are checked
#   PR_TEXT               optional pull request title and body
set -euo pipefail

export CONTENT_POLICY_REGEX="${CONTENT_POLICY_REGEX:-}"
status=0

scan() { # reads NUL-separated paths on stdin, prints path:line for each finding
  xargs -0 perl -CSD -ne '
    BEGIN { $re = $ENV{CONTENT_POLICY_REGEX}; }
    if (/\p{Cyrillic}/ || ($re ne "" && /$re/i)) { print "$ARGV:$.\n"; }
    close ARGV if eof;
  '
}

files=$(git ls-files -z \
  | grep -zvE '(^|/)(package-lock\.json|Cargo\.lock|go\.sum|.*\.(png|jpg|jpeg|gif|ico|zip|woff2?))$' \
  | scan || true)
if [ -n "$files" ]; then
  echo "Content policy: tracked files"
  echo "$files"
  status=1
fi

check_text() { # $1 label, text on stdin
  local tmp
  tmp=$(mktemp)
  cat >"$tmp"
  if [ -s "$tmp" ] && printf '%s\0' "$tmp" | scan | grep -q .; then
    echo "Content policy: $1"
    status=1
  fi
  rm -f "$tmp"
}

if [ -n "${BASE_SHA:-}" ]; then
  check_text "commit messages in $BASE_SHA..HEAD" < <(git log --format='%an %ae%n%B' "$BASE_SHA..HEAD")
fi
if [ -n "${PR_TEXT:-}" ]; then
  check_text "pull request title or body" < <(printf '%s\n' "$PR_TEXT")
fi

if [ "$status" -eq 0 ]; then
  if [ -z "$CONTENT_POLICY_REGEX" ]; then
    echo "Content policy: passed (English-only check; extra pattern not configured)"
  else
    echo "Content policy: passed"
  fi
fi
exit "$status"
