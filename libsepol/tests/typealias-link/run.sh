#!/bin/sh
#
# Regression test for type alias enablement when linking modular policy.
#
# The modules in modules/ require a type alias declared by another module.
# is_id_enabled() must look the alias up under the primary type's value, so
# that the requirement is met and optional blocks guarded by it stay enabled.
#
# The base policy is the small MLS policy used by the checkpolicy tests.
#
set -u

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TOP=$(CDPATH= cd -- "$HERE/../../.." && pwd)

# Base policy from another test suite; BASE_CONF can override it.
: "${BASE_CONF:=$TOP/checkpolicy/tests/policy_minimal_mls.conf}"

# Prefer the tools from this build tree, otherwise use PATH.
if [ -x "$TOP/checkpolicy/checkmodule" ] &&
   [ -x "$TOP/checkpolicy/checkpolicy" ] &&
   [ -x "$TOP/semodule-utils/semodule_package/semodule_package" ] &&
   [ -x "$TOP/semodule-utils/semodule_link/semodule_link" ] &&
   [ -x "$TOP/semodule-utils/semodule_expand/semodule_expand" ]; then
	: "${CHECKMODULE:=$TOP/checkpolicy/checkmodule}"
	: "${CHECKPOLICY:=$TOP/checkpolicy/checkpolicy}"
	: "${SEMODULE_PACKAGE:=$TOP/semodule-utils/semodule_package/semodule_package}"
	: "${SEMODULE_LINK:=$TOP/semodule-utils/semodule_link/semodule_link}"
	: "${SEMODULE_EXPAND:=$TOP/semodule-utils/semodule_expand/semodule_expand}"
fi
: "${CHECKMODULE:=checkmodule}"
: "${CHECKPOLICY:=checkpolicy}"
: "${SEMODULE_PACKAGE:=semodule_package}"
: "${SEMODULE_LINK:=semodule_link}"
: "${SEMODULE_EXPAND:=semodule_expand}"

# Use the libsepol from this build tree if there is one.
if [ -f "$TOP/libsepol/src/libsepol.so.2" ]; then
	LD_LIBRARY_PATH="$TOP/libsepol/src${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
	export LD_LIBRARY_PATH
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

failures=0

pass()
{
	echo "PASS: $*"
}

fail()
{
	echo "FAIL: $*" >&2
	failures=$((failures + 1))
}

fatal()
{
	echo "FATAL: $*" >&2
	exit 2
}

show_log()
{
	[ -f "$1" ] && sed 's/^/    /' "$1"
}

build()
{
	[ -f "$BASE_CONF" ] || fatal "base policy not found: $BASE_CONF"

	if ! "$CHECKMODULE" -M -U allow "$BASE_CONF" \
		-o "$tmp/base.mod" >"$tmp/build.log" 2>&1 ||
	   ! "$SEMODULE_PACKAGE" -o "$tmp/base.pp" -m "$tmp/base.mod" \
		>>"$tmp/build.log" 2>&1; then
		show_log "$tmp/build.log"
		fatal "could not build the base policy"
	fi

	for module in typealias_primary typealias_hard typealias_optional \
		      typealias_optional_else typealias_neverallow; do
		if ! "$CHECKMODULE" -M -m "$HERE/modules/$module.te" \
			-o "$tmp/$module.mod" >>"$tmp/build.log" 2>&1 ||
		   ! "$SEMODULE_PACKAGE" -o "$tmp/$module.pp" \
			-m "$tmp/$module.mod" >>"$tmp/build.log" 2>&1; then
			show_log "$tmp/build.log"
			fatal "could not build module $module"
		fi
	done
}

link()
{
	out=$1
	shift
	"$SEMODULE_LINK" -o "$out" "$tmp/base.pp" "$@" >"$out.log" 2>&1
}

expand()
{
	"$SEMODULE_EXPAND" "$1" "$2" >"$2.log" 2>&1
}

dump()
{
	"$CHECKPOLICY" -b -M -F -o "$2" "$1" >"$2.log" 2>&1
}

# expect_line <dump> <extended regex> <message>
expect_line()
{
	if grep -qE -- "$2" "$1"; then
		pass "$3"
	else
		fail "$3"
	fi
}

# refute_line <dump> <extended regex> <message>
refute_line()
{
	if grep -qE -- "$2" "$1"; then
		fail "$3"
	else
		pass "$3"
	fi
}

build

# 1. A module with a global requirement on an alias must link, even though
#    the module declaring the alias comes later on the command line.
if link "$tmp/global.lnk" "$tmp/typealias_hard.pp" "$tmp/typealias_primary.pp"; then
	pass "global requirement on a type alias was resolved"
else
	fail "global requirement on a type alias was not resolved"
	show_log "$tmp/global.lnk.log"
fi

# 2. An optional block guarded by an alias requirement must stay enabled.
if link "$tmp/optional.lnk" "$tmp/typealias_primary.pp" "$tmp/typealias_optional.pp" &&
   expand "$tmp/optional.lnk" "$tmp/optional.bin" &&
   dump "$tmp/optional.bin" "$tmp/optional.conf"; then
	expect_line "$tmp/optional.conf" '^type typealias_opt_t;' \
		"optional block guarded by an alias requirement was kept"
	expect_line "$tmp/optional.conf" '^allow typealias_opt_t ' \
		"rules in the alias-guarded optional block were kept"
else
	fail "optional block guarded by an alias requirement was dropped"
	show_log "$tmp/optional.lnk.log"
	show_log "$tmp/optional.bin.log"
	show_log "$tmp/optional.conf.log"
fi

# 3. The optional branch must be taken and the else branch must not be.
if link "$tmp/else.lnk" "$tmp/typealias_primary.pp" "$tmp/typealias_optional_else.pp" &&
   expand "$tmp/else.lnk" "$tmp/else.bin" &&
   dump "$tmp/else.bin" "$tmp/else.conf"; then
	expect_line "$tmp/else.conf" '^type typealias_optelse_t;' \
		"optional branch guarded by an alias requirement was kept"
	refute_line "$tmp/else.conf" '^allow typealias_else_t ' \
		"else branch of an alias-guarded optional block was not taken"
else
	fail "optional/else policy mishandled an alias requirement"
	show_log "$tmp/else.lnk.log"
	show_log "$tmp/else.bin.log"
	show_log "$tmp/else.conf.log"
fi

# 4. A neverallow in the alias-guarded optional block must still be enforced.
if ! link "$tmp/neverallow.lnk" "$tmp/typealias_primary.pp" \
	"$tmp/typealias_neverallow.pp"; then
	fail "could not link the neverallow modules"
	show_log "$tmp/neverallow.lnk.log"
elif expand "$tmp/neverallow.lnk" "$tmp/neverallow.bin"; then
	fail "neverallow in an alias-guarded optional block was bypassed"
	show_log "$tmp/neverallow.bin.log"
elif grep -qi 'neverallow violated' "$tmp/neverallow.bin.log"; then
	pass "neverallow in an alias-guarded optional block was enforced"
else
	fail "neverallow expansion failed for an unrelated reason"
	show_log "$tmp/neverallow.bin.log"
fi

if [ "$failures" -ne 0 ]; then
	echo "typealias-link: $failures check(s) failed" >&2
	exit 1
fi

echo "typealias-link: all checks passed"
