#!/bin/sh
# Source invariant: prefix routing is turned on only through the rule's own
# arguments (prefix_affinity_mode), never by a build define or an environment
# variable. The test switch that once did so is gone, and nothing in this tree
# may name it again: neither its build define, its environment variable nor
# its helper.
#
# The names are put together from parts below, so this script does not match
# itself. Scanned: the whole tree (sources, build files, workflows, scripts),
# but not .git and not the libbpf submodule.
#
#   sh check_no_radix_test_switch.sh    (from anywhere; exit 1 on a match)
set -eu
cd "$(dirname "$0")/.."

r=RADIX
pat="HAVE_${r}_TEST_SWITCH|LLB_${r}_POOLS|sp_radix_test""_arg"

bad=$(grep -rInE --exclude-dir=.git --exclude-dir=libbpf "$pat" . || true)

if [ -n "$bad" ]; then
  echo "the radix test switch is named again (prefix routing is set by the rule only):"
  echo "$bad"
  exit 1
fi
echo "radix test switch: OK (named nowhere)"
