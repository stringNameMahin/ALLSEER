#!/usr/bin/env bash
# Print one GitHub error annotation that names every failed test and the first
# thing it said. Reading a log takes a GitHub account; an annotation does not.
# Prints nothing when no test failed.
# Usage: annotate-failures.sh <title> <test.json>
set -euo pipefail

jq -R 'fromjson? // empty' "$2" | jq -rs --arg title "$1" '
  def esc: gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
  map(select(type == "object" and .Test != null)) as $ev
  | ($ev | map(select(.Action == "fail"))) as $failed
  | (reduce ($ev[] | select(.Action == "output" and ((.Output // "") | test("_test\\.go:[0-9]+: ")))) as $e
      ({}; .["\($e.Package) \($e.Test)"] //= ($e.Output | gsub("^\\s+|\\s+$"; "") | .[:300]))) as $said
  | if ($failed | length) == 0 then empty else
      "::error title=\($title | esc | gsub(":"; "%3A") | gsub(","; "%2C"))::"
      + ($failed | sort_by(.Package, .Test)[:60]
         | map("\(.Test) (\(.Elapsed // 0)s) \($said["\(.Package) \(.Test)"] // "")") | join("\n") | esc)
    end
'
