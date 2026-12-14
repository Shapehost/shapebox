#!/usr/bin/env bash
# Evaluate the shipped rule labels offline. No running Alertmanager is needed.
set -euo pipefail
cd "$(dirname "$0")/../.."
config=packaging/alertmanager/beta.example.yml
amtool check-config "$config"

check_route() {
  local expected=$1
  shift
  amtool config routes test --config.file="$config" --verify.receivers="$expected" "$@" >/dev/null
}

# The rulecheck package checks the rule files' restricted YAML format.
# Reject incomplete pairs so a format change cannot silently drop a rule.
for file in packaging/prometheus/*-alerts.yml; do
  awk '
    $1 == "-" && $2 == "alert:" {
      if (name || NF != 3) exit 1
      name=$3
    }
    $1 == "severity:" {
      if (!name || NF != 2) exit 1
      print name, $2
      name=""
      count++
    }
    END { if (name || !count) exit 1 }
  ' "$file" | while read -r name severity; do
    case "$severity" in
      critical) receiver=beta-owner ;;
      warning) receiver=no-page ;;
      *) echo "Unexpected severity for $name" >&2; exit 1 ;;
    esac
    check_route "$receiver" "alertname=$name" "severity=$severity"
  done
  echo "Checked $file"
done
check_route no-page alertname=MissingSeverity
check_route no-page alertname=UnknownSeverity severity=other
